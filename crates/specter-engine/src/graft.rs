//! A walk's answer committed to its watch's view, the claims of the entries under the walk's target
//! brought to that view, and a view let go whole with the claims under it.

use crate::claim::{claim_watch, release_watch};
use crate::model::{Baseline, ClaimKey, Tree, TreeSnapshot, Watch, Watches};
use crate::output::StepOutput;
use smallvec::SmallVec;
use specter_core::{
    ChildEntry, ClassSet, Diagnostic, Diff, DirChild, DirSnapshot, LossyPath, ResourceId,
    ResourceKind, WatchId, diff_dir_pair, splice,
};
use std::sync::Arc;

/// A walk's answer that read all it was sent for, as its commit took it: the diff the view moved
/// by, its entries read at the walk's root, what the commit was made over there, and the answer.
#[derive(Debug)]
pub(crate) struct Commit {
    pub(crate) diff: Diff,
    pub(crate) prior: PriorView,
    pub(crate) answer: TreeSnapshot,
}

/// What a commit was made over, at its walk's root.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PriorView {
    /// No view and no baseline: the watch's first read, which its install takes as the baseline.
    /// Everything it shows is what the watch attached over.
    Nothing,
    /// No view, over a baseline: the anchor appeared, or returned. Every entry is seen for the first
    /// time.
    Absence,
    /// The view there before the commit.
    View(TreeSnapshot),
}

impl PriorView {
    /// What a commit made over `prior`, the view at its walk's root, finds: the view, or, where there
    /// is none, the watch's first read or a return to its baseline.
    pub(crate) fn new(prior: Option<TreeSnapshot>, baseline: &Baseline) -> Self {
        match (prior, baseline) {
            (Some(prior), _) => Self::View(prior),
            (None, Baseline::Unset) => Self::Nothing,
            (None, Baseline::Absent | Baseline::Snapshot(_)) => Self::Absence,
        }
    }
}

/// Walk `relative` component-by-component beneath `base`, ensuring each slot, so an entry that comes
/// before its parent's makes its parents' slots first. Returns `None` if `relative` is empty, as
/// [`find_descendant`] does.
pub(crate) fn ensure_descendant(
    tree: &mut Tree, base: ResourceId, relative: &str,
) -> Option<ResourceId> {
    let mut segments = relative.split('/').filter(|s| !s.is_empty()).peekable();
    segments.peek()?;
    let mut current = base;
    for segment in segments {
        current = tree
            .ensure_child(current, segment)
            .expect("current is the base or just minted by a prior loop iteration");
    }
    Some(current)
}

/// Walk `relative` component-by-component to find an existing slot. Returns `None` if any segment
/// fails to resolve OR if `relative` contains no non-empty segments (symmetric with
/// [`ensure_descendant`] — neither helper degrades to "return the base" for an empty relative path).
///
/// `pub(crate)` so descendant-aware sites outside graft can resolve a relative path under a base
/// without duplicating the component-walk.
///
/// **Empty-`relative` discipline.** A `Diff` entry's path (`EntryRef::relative`) is non-empty by
/// walker construction, but its type admits the empty string. Returning `Some(base)` on the empty
/// case would cascade into [`release_deleted`] releasing and reaping at the base itself — risking
/// an anchor's reap from a malformed diff entry. The `peek` short-circuit removes that hazard at
/// the entry gate.
pub(crate) fn find_descendant(tree: &Tree, base: ResourceId, relative: &str) -> Option<ResourceId> {
    let mut segments = relative.split('/').filter(|s| !s.is_empty()).peekable();
    segments.peek()?;
    let mut current = base;
    for segment in segments {
        current = tree.find(current, segment)?;
    }
    Some(current)
}

// ---------------------------------------------------------------------------
// the releases, the claims, and graft
// ---------------------------------------------------------------------------

/// The classes the kernel watch on `entry`, which `listing` holds, is asked with for `watch`, where
/// the entry holds one: `watch`'s mask for a directory the walk listed, and for a regular file where
/// the mask hears files. A mount point — a directory the walk did not list, on another device than
/// `listing` — is watched for its departure alone, under a mask that hears one (`structure`): on
/// Linux its own watch is the one an unmount raises a note on. Nothing else holds a watch: a symlink
/// or a special file ([`ResourceKind::try_from`]), a directory the walk could not read, or a boundary
/// on its listing's device, whose coming and going its listing's watch reports.
fn watched_as(watch: &Watch, listing: &DirSnapshot, entry: &ChildEntry) -> Option<ClassSet> {
    match entry {
        ChildEntry::Leaf(leaf) => {
            let regular = matches!(ResourceKind::try_from(leaf.kind()), Ok(ResourceKind::File));
            // A file's own watch says its content and its metadata; its coming and going is its
            // directory's.
            (regular && watch.events().intersects(ClassSet::CONTENT | ClassSet::METADATA))
                .then_some(watch.events())
        }
        ChildEntry::Dir(DirChild::Covered(_)) => Some(watch.events()),
        ChildEntry::Dir(DirChild::Uncovered(fs_id)) => {
            let mount = fs_id.device() != listing.root_metadata().fs_id().device();
            (mount && watch.events().contains(ClassSet::STRUCTURE)).then_some(ClassSet::EMPTY)
        }
        ChildEntry::Dir(DirChild::Denied(_)) => None,
    }
}

/// Give back the [`ClaimKey::Descendant`] claim `watch` holds at each entry `diff` deleted or renamed
/// away, relative paths under `base`, and reap each slot nothing holds any more.
///
/// A release reads the slot's claims, never [`watched_as`]: what the watch holds there is given back,
/// so no change in what an install would decide — what the name holds since, or a rule that moved —
/// can strand a kernel watch. A slot the watch made with no kernel watch has nothing to give back,
/// and is reaped all the same.
pub(crate) fn release_deleted(
    diff: &Diff, watch: WatchId, base: ResourceId, tree: &mut Tree, out: &mut StepOutput,
) {
    let key = ClaimKey::Descendant(watch);
    // Reversed, the chain yields every `renamed.from` and then every `deleted`, each list
    // reverse-lex, so a child goes before its parent. That spares [`Tree::try_reap`] its cascade,
    // nothing more: the cascade reaps a parent its last child let go in any order.
    let deleted = diff.deleted.iter().chain(diff.renamed.iter().map(|r| &r.from));
    for entry in deleted.rev() {
        if let Some(resource) = find_descendant(tree, base, entry.relative.as_str()) {
            release_watch(tree, resource, key, out);
            tree.try_reap(resource);
        }
    }
}

/// Take `id`'s view and give back every claim under it ([`release_deleted`], over all the view
/// lists): the view's entries are those claims' membership, so the two go together, at the anchor's
/// loss and at the watch's reap. Nothing where the watch holds no view, or a file's, which lists
/// nothing below its anchor: a second call finds none.
pub(crate) fn release_view(
    id: WatchId, tree: &mut Tree, watches: &mut Watches, out: &mut StepOutput,
) {
    let Some(watch) = watches.get_mut(id) else {
        return;
    };
    let anchor = watch.anchor();
    let Some(TreeSnapshot::Dir(listing)) = watch.take_view() else {
        return;
    };
    release_deleted(&Diff::all_deleted(&listing), id, anchor, tree, out);
}

/// Ensure a slot under `base` for each entry `diff` created or renamed to, and claim its kernel watch
/// for `watch` where the entry, as `answer` lists it, holds one ([`watched_as`]). `answer` is the
/// walk's answer at `base`, which is live (graft's target): every slot made lies below it. Each
/// listing on an entry's way is asked before its slot is made, so an entry `answer` does not list
/// makes none; a diff made over `answer` lists no such entry.
///
/// The slots are made in the diff's order, the created entries before those renamed to. No order is
/// promised by it: a slot's number is its place in the Tree's allocation history, a reaped number
/// is handed out again, and a per-file run starts its Effects by that number
/// ([`specter_core::Effect::resource`]).
fn claim_created(
    diff: &Diff, watch: &Watch, id: WatchId, base: ResourceId, answer: &DirSnapshot,
    tree: &mut Tree, out: &mut StepOutput,
) {
    let key = ClaimKey::Descendant(id);
    // The chain of directories the entry in hand may lie in, outermost first: each by its path under
    // `base`, its slot, and the answer's listing of it. `diff.created` is depth-first pre-order, so
    // an entry lies in the directory last pushed or in one pushed before it, and the frames past
    // that one are done with. An entry whose directory the chain does not hold — the root's, one
    // the view already held, or one `renamed.to` reaches out of that order, following the prior's —
    // finds it from `base`.
    let mut frames: SmallVec<[(&str, ResourceId, &DirSnapshot); 8]> = SmallVec::new();
    let created = diff.created.iter().chain(diff.renamed.iter().map(|r| &r.to));
    'entries: for entry in created {
        let relative = entry.relative.as_str();
        let (parent, name) = relative.rsplit_once('/').unwrap_or(("", relative));
        while frames.last().is_some_and(|&(path, ..)| path != parent) {
            frames.pop();
        }
        let (dir, listing) = match frames.last() {
            Some(&(_, dir, listing)) => (dir, listing),
            // The answer's listings and the Tree's slots descended together by the names above the
            // entry's own, each slot made where the Tree holds none, so an entry that comes before
            // its directory's own makes that directory's slot first; kept for the entries after it.
            None => {
                let (mut dir, mut listing) = (base, answer);
                let mut above = relative.split('/');
                above.next_back();
                for segment in above {
                    let Some(below) = listing.find_covered_dir(segment) else {
                        continue 'entries;
                    };
                    dir = tree.ensure_child(dir, segment).expect("the commit's root is live");
                    listing = below;
                }
                frames.push((parent, dir, listing));
                (dir, listing)
            }
        };
        let Some(read) = listing.entries().get(name) else {
            continue;
        };
        let resource = tree.ensure_child(dir, name).expect("the commit's root is live");
        if let Some(mask) = watched_as(watch, listing, read) {
            claim_watch(tree, resource, key, mask, out);
        }
        if let ChildEntry::Dir(DirChild::Covered(below)) = read {
            frames.push((relative, resource, below));
        }
    }
}

/// Ask again for the watch of each slot at or under `base` the Tree holds departed — its object left
/// its name, or an overflow lost word of it — while `watch`'s view kept the entry: a commit that
/// still shows it claims it again, at the mask it holds there, and the slot's mark is what asks
/// ([`Tree::claim`]). The anchor is such a slot where its departure was its run's: the rebase's
/// commit shows what holds its name now. Identity cannot tell two objects under one name apart where
/// the file system hands a freed inode number back, so an entry made again diffs as modified, or
/// not at all, and no claim of it leaves or arrives.
pub(crate) fn claim_departed(
    watch: WatchId, base: ResourceId, tree: &mut Tree, out: &mut StepOutput,
) {
    let keys = [ClaimKey::Anchor(watch), ClaimKey::Descendant(watch)];
    let departed: SmallVec<[(ResourceId, ClaimKey, ClassSet); 4]> = tree
        .departed()
        .filter(|&resource| resource == base || tree.ancestors(resource).any(|above| above == base))
        .filter_map(|resource| {
            let claims = tree.get(resource)?.claims();
            keys.into_iter().find_map(|key| Some((resource, key, *claims.get(&key)?)))
        })
        .collect();
    for (resource, key, mask) in departed {
        claim_watch(tree, resource, key, mask, out);
    }
}

/// Commit `answer`, a walk's answer at `target`, to `id`'s view: splice it in, whatever its hash
/// ([`splice`]); bring the claims under `target` to the view — the entries it dropped release theirs
/// ([`release_deleted`]), those it added claim theirs as it lists them ([`claim_created`]), and those
/// it still shows that the Tree holds departed ask again ([`claim_departed`]); and install the view
/// ([`crate::model::Watch::install_view_dir`]).
///
/// Returns what it committed; `None` where the view holds no place for it, which changes nothing.
#[must_use]
pub(crate) fn graft(
    id: WatchId, target: ResourceId, answer: &Arc<DirSnapshot>, tree: &mut Tree,
    watches: &mut Watches, out: &mut StepOutput,
) -> Option<Commit> {
    let watch = watches.get(id)?;
    // Before any release or claim, so an answer the view holds no place for leaves the Tree as it is.
    let Some((view, replaced)) = tree
        .names_between(watch.anchor(), target)
        .and_then(|names| splice(watch.view_dir(), &names, Arc::clone(answer)))
    else {
        out.diagnostics.push(Diagnostic::SpliceCrossedUncovered {
            watch: watch.reference(id),
            path: tree.path_of(target).map(LossyPath::from),
        });
        return None;
    };
    // At `target`, the base of every release and claim, so no entry walks the path to it again.
    let diff = match replaced {
        Some(listing) => diff_dir_pair(listing, answer),
        None => Diff::all_created(answer),
    };
    // Releases before claims: a name whose kind changed is a delete and a create of one segment,
    // and the release reaps the old slot, so the claim takes a fresh one; claimed first, the release
    // would then let the new watch go. The departed slots come last, once they are the entries the
    // view still shows.
    release_deleted(&diff, id, target, tree, out);
    claim_created(&diff, watch, id, target, answer, tree, out);
    claim_departed(id, target, tree, out);
    let commit = Commit {
        diff,
        prior: PriorView::new(replaced.cloned().map(TreeSnapshot::Dir), watch.baseline()),
        answer: TreeSnapshot::Dir(Arc::clone(answer)),
    };
    watches.get_mut(id)?.install_view_dir(view);
    Some(commit)
}

#[cfg(test)]
mod tests {
    use super::{find_descendant, release_deleted};
    use crate::model::{Tree, Watch, Watches};
    use crate::output::StepOutput;
    use crate::testkit::{anchor_request, asks};
    use compact_str::CompactString;
    use smallvec::smallvec;
    use specter_core::testkit::{covered_at, dir_snapshot_nested_at, leaf};
    use specter_core::{
        ClassSet, Diff, EntryKind, EntryRef, FsIdentity, ResourceId, ResourceKind, WatchId,
        WatchRequest,
    };

    /// A watch on the directory `/root` under the default scan, attached, its mask `events`: a mask
    /// that hears files (`content`, `metadata`) watches each regular file a read lists, one that
    /// hears listings alone (`structure`) the directories alone.
    fn anchor(events: ClassSet) -> (Tree, Watches, ResourceId, WatchId) {
        let mut tree = Tree::default();
        let mut watches = Watches::default();
        let fs_root = tree.ensure_root();
        let resource = tree.ensure_child(fs_root, "root").expect("a live /");
        let mut watch =
            Watch::requested(resource, &WatchRequest { events, ..anchor_request("root", "/root") });
        let _ = watch.materialize_anchor(ResourceKind::Dir);
        let watch = watches.insert(&mut tree, watch);
        (tree, watches, resource, watch)
    }

    mod claim_created {
        use super::*;
        use crate::graft::claim_created;
        use crate::model::ClaimKey;
        use specter_core::diff_dir_pair;

        #[test]
        fn a_subtree_only_watch_claims_dir_creates_only() {
            // Diff::all_created over a fresh response ⇒ every entry is a creation. A mask that hears
            // listings alone ⇒ the Dir's watch is asked for, the Leaf's is not.
            let (mut tree, watches, root, watch) = anchor(ClassSet::STRUCTURE);
            let response = dir_snapshot_nested_at(
                100,
                &[("a.rs", leaf(EntryKind::File, 1)), ("sub", covered_at(2, &[]))],
            );
            let diff = Diff::all_created(&response);

            let mut out = StepOutput::default();
            claim_created(
                &diff,
                watches.get(watch).unwrap(),
                watch,
                root,
                &response,
                &mut tree,
                &mut out,
            );
            assert!(tree.find(root, "a.rs").is_some());
            let sub = tree.find(root, "sub").expect("a slot for the Dir");
            assert_eq!(
                asks(&tree, &out),
                [(sub, Some(ClassSet::STRUCTURE))],
                "the Dir's watch alone"
            );
        }

        #[test]
        fn a_per_file_watch_claims_a_leaf_create() {
            // A mask that hears files ⇒ a Leaf's watch is asked for too.
            let (mut tree, watches, root, watch) = anchor(ClassSet::CONTENT);
            let response = dir_snapshot_nested_at(
                100,
                &[("a.rs", leaf(EntryKind::File, 1)), ("sub", covered_at(2, &[]))],
            );
            let diff = Diff::all_created(&response);

            let mut out = StepOutput::default();
            claim_created(
                &diff,
                watches.get(watch).unwrap(),
                watch,
                root,
                &response,
                &mut tree,
                &mut out,
            );
            let slot = |name| tree.find(root, name).expect("a slot the response lists");
            assert_eq!(
                asks(&tree, &out),
                [(slot("a.rs"), Some(ClassSet::CONTENT)), (slot("sub"), Some(ClassSet::CONTENT))],
                "the watch of both the Dir and the Leaf under per-file"
            );
        }

        /// A first read makes its slots in its diff's order, a directory's before those of what it
        /// holds and of the siblings after it, and claims each entry as its own listing holds it.
        /// The order is held for what reads it: a per-file run starts its Effects by slot. `d.txt`
        /// and `d2` open with `d`'s name and are not under it.
        #[test]
        fn a_first_read_makes_its_slots_in_its_diffs_order() {
            let (mut tree, watches, root, watch) = anchor(ClassSet::CONTENT);
            let d = covered_at(
                2,
                &[
                    ("e", covered_at(3, &[("f", leaf(EntryKind::File, 4))])),
                    ("g", leaf(EntryKind::File, 5)),
                ],
            );
            let response = dir_snapshot_nested_at(
                100,
                &[
                    ("d", d),
                    ("d.txt", leaf(EntryKind::File, 6)),
                    ("d2", covered_at(7, &[("h", leaf(EntryKind::File, 8))])),
                    ("z", leaf(EntryKind::Symlink, 9)),
                ],
            );
            let diff = Diff::all_created(&response);

            let mut out = StepOutput::default();
            claim_created(
                &diff,
                watches.get(watch).unwrap(),
                watch,
                root,
                &response,
                &mut tree,
                &mut out,
            );
            let slots: Vec<ResourceId> = diff
                .created
                .iter()
                .map(|entry| {
                    find_descendant(&tree, root, &entry.relative).expect("the entry's slot")
                })
                .collect();
            assert_eq!(tree.len(), 2 + slots.len(), "`/` and `/root`, and no other beside them");
            assert!(slots.is_sorted(), "{slots:?}");
            let claimed: Vec<&str> = diff
                .created
                .iter()
                .zip(&slots)
                .filter(|&(_, &slot)| {
                    tree.get(slot).is_some_and(crate::model::Resource::is_claimed)
                })
                .map(|(entry, _)| entry.relative.as_str())
                .collect();
            assert_eq!(claimed, ["d", "d/e", "d/e/f", "d/g", "d.txt", "d2", "d2/h"]);
        }

        #[test]
        fn an_inode_change_releases_then_claims() {
            // Diff carries both a `deleted` and a `created` entry for "foo" (delete-then-create
            // across an inode change). Both Dirs ⇒ the deleted's watch let go, the created's asked
            // for, at a slot of its own.
            let (mut tree, watches, root, watch) = anchor(ClassSet::STRUCTURE);
            // Pre-materialise the prior Dir slot with the matching mask.
            let foo = tree.ensure_child(root, "foo").expect("test live parent");
            crate::claim::claim_watch(
                &mut tree,
                foo,
                crate::model::ClaimKey::Descendant(watch),
                ClassSet::STRUCTURE,
                &mut StepOutput::default(),
            );

            let diff = Diff {
                deleted: smallvec![EntryRef {
                    relative: CompactString::new("foo"),
                    kind: EntryKind::Dir,
                    fs_id: FsIdentity::synthetic(1, 0),
                }],
                created: smallvec![EntryRef {
                    relative: CompactString::new("foo"),
                    kind: EntryKind::Dir,
                    fs_id: FsIdentity::synthetic(2, 0),
                }],
                ..Default::default()
            };

            let mut out = StepOutput::default();
            release_deleted(&diff, watch, root, &mut tree, &mut out);
            claim_created(
                &diff,
                watches.get(watch).unwrap(),
                watch,
                root,
                &dir_snapshot_nested_at(100, &[("foo", covered_at(2, &[]))]),
                &mut tree,
                &mut out,
            );
            let created = tree.find(root, "foo").expect("a slot for the created Dir");
            assert_eq!(asks(&tree, &out), [(foo, None), (created, Some(ClassSet::STRUCTURE))]);
        }

        /// A directory the view held, moved into a created one and given a new entry, puts that entry
        /// before its directory's own, a rename's: each entry created or renamed to takes a slot
        /// and its ask, once, in the listing that holds it, and the Tree holds no other slot.
        #[test]
        fn a_move_into_a_created_directory_claims_each_entry_once() {
            let (mut tree, watches, root, watch) = anchor(ClassSet::CONTENT);
            let view = dir_snapshot_nested_at(
                100,
                &[("held", covered_at(2, &[("x", leaf(EntryKind::File, 3))]))],
            );
            let held = covered_at(
                2,
                &[("new", leaf(EntryKind::File, 4)), ("x", leaf(EntryKind::File, 3))],
            );
            let answer = dir_snapshot_nested_at(
                100,
                &[(
                    "c",
                    covered_at(
                        5,
                        &[
                            ("a", leaf(EntryKind::File, 6)),
                            ("held", held),
                            ("z", leaf(EntryKind::File, 7)),
                        ],
                    ),
                )],
            );
            let diff = diff_dir_pair(&view, &answer);
            let entries: Vec<&str> = diff
                .created
                .iter()
                .chain(diff.renamed.iter().map(|rename| &rename.to))
                .map(|entry| entry.relative.as_str())
                .collect();
            assert_eq!(
                entries,
                ["c", "c/a", "c/held/new", "c/z", "c/held", "c/held/x"],
                "premise: the new entry comes before its directory's own, a rename's"
            );

            let mut out = StepOutput::default();
            claim_created(
                &diff,
                watches.get(watch).unwrap(),
                watch,
                root,
                &answer,
                &mut tree,
                &mut out,
            );
            let slots: Vec<ResourceId> = entries
                .iter()
                .map(|relative| find_descendant(&tree, root, relative).expect("the entry's slot"))
                .collect();
            assert_eq!(tree.len(), 2 + slots.len(), "`/` and `/root`, and no other beside them");
            let claim = ClaimKey::Descendant(watch);
            let asked = slots.into_iter().map(|slot| (slot, smallvec![claim])).collect();
            assert_eq!(out.asks, asked);
        }
    }

    mod release_deleted {
        use super::*;
        use specter_core::SubtreeScan;
        use std::num::NonZeroU32;

        #[test]
        fn a_dir_deletion_releases_its_watch() {
            // Diff carries a single `deleted` entry for a covered Dir; the helper must release the
            // watch's claim, and the slot's watch is let go.
            let (mut tree, _, root, watch) = anchor(ClassSet::STRUCTURE);
            // Materialise the Dir slot first so the delete path has something to `release_watch`
            // against. Pre-populate with the same claim release_deleted will drop on delete (the
            // watch's events, here STRUCTURE).
            let sub_dir = tree.ensure_child(root, "sub").expect("test live parent");
            crate::claim::claim_watch(
                &mut tree,
                sub_dir,
                crate::model::ClaimKey::Descendant(watch),
                ClassSet::STRUCTURE,
                &mut StepOutput::default(),
            );

            let diff = Diff {
                deleted: smallvec![EntryRef {
                    relative: CompactString::new("sub"),
                    kind: EntryKind::Dir,
                    fs_id: FsIdentity::synthetic(2, 0),
                }],
                ..Default::default()
            };

            let mut out = StepOutput::default();
            release_deleted(&diff, watch, root, &mut tree, &mut out);
            assert_eq!(asks(&tree, &out), [(sub_dir, None)], "the deleted Dir's watch let go");
        }

        #[test]
        fn a_per_file_leaf_deletion_releases_its_watch() {
            // A mask that hears files: a covered Leaf holds its watch's claim, and its deletion lets
            // it go, as its creation claimed it.
            let (mut tree, _, root, watch) = anchor(ClassSet::CONTENT);
            let leaf = tree.ensure_child(root, "a.rs").expect("test live parent");
            crate::claim::claim_watch(
                &mut tree,
                leaf,
                crate::model::ClaimKey::Descendant(watch),
                ClassSet::CONTENT,
                &mut StepOutput::default(),
            );

            let diff = Diff {
                deleted: smallvec![EntryRef {
                    relative: CompactString::new("a.rs"),
                    kind: EntryKind::File,
                    fs_id: FsIdentity::synthetic(1, 0),
                }],
                ..Default::default()
            };

            let mut out = StepOutput::default();
            release_deleted(&diff, watch, root, &mut tree, &mut out);
            assert_eq!(asks(&tree, &out), [(leaf, None)]);
        }

        #[test]
        fn a_release_gives_back_the_held_watch_whatever_the_slot_became() {
            // A bind can place a shared slot's watch anew on a directory between this watch's install
            // and its release: at the rim of a one-level bound a directory is a boundary, where no
            // install puts a kernel watch. The release gives the per-file claim back all the same,
            // or it, the slot and its kernel watch would stay for the daemon's lifetime.
            let mut tree = Tree::default();
            let mut watches = Watches::default();
            let fs_root = tree.ensure_root();
            let resource = tree.ensure_child(fs_root, "root").expect("a live /");
            let one_level = SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build();
            let request = WatchRequest {
                scan: one_level,
                events: ClassSet::CONTENT,
                ..anchor_request("root", "/root")
            };
            let mut watch = Watch::requested(resource, &request);
            let _ = watch.materialize_anchor(ResourceKind::Dir);
            let watch = watches.insert(&mut tree, watch);
            let leaf = tree.ensure_child(resource, "current").expect("test live parent");
            crate::claim::claim_watch(
                &mut tree,
                leaf,
                crate::model::ClaimKey::Descendant(watch),
                ClassSet::CONTENT,
                &mut StepOutput::default(),
            );

            // Placed anew: another claim's bind found a directory under the name.
            tree.set_kind(leaf, ResourceKind::Dir);

            let diff = Diff {
                deleted: smallvec![EntryRef {
                    relative: CompactString::new("current"),
                    kind: EntryKind::File,
                    fs_id: FsIdentity::synthetic(1, 0),
                }],
                ..Default::default()
            };
            let mut out = StepOutput::default();
            release_deleted(&diff, watch, resource, &mut tree, &mut out);
            assert_eq!(
                asks(&tree, &out),
                [(leaf, None)],
                "a release gives back the watch the watch holds, whatever the slot's kind became",
            );
        }
    }

    mod graft {
        use super::*;
        use crate::graft::{PriorView, graft};
        use crate::model::{ClaimKey, TreeSnapshot};
        use specter_core::testkit::{covered, uncovered};
        use specter_core::{ChildEntry, Diagnostic, DirChild, DirMetadata, DirSnapshot, LossyPath};
        use std::collections::BTreeMap;
        use std::path::Path;
        use std::sync::Arc;
        use std::time::{Duration, UNIX_EPOCH};

        /// An answer whose entries the view holds is installed for its stamps — here a listing below
        /// the target whose stamp moved with no net change — and asks for no watch.
        #[test]
        fn installs_the_stamps_of_an_answer_whose_entries_the_view_holds() {
            let (mut tree, mut watches, root, watch) = anchor(ClassSet::STRUCTURE);
            let view = |secs| {
                let stamp = DirMetadata::synthetic(
                    UNIX_EPOCH + Duration::from_secs(secs),
                    FsIdentity::synthetic(2, 0),
                );
                dir_snapshot_nested_at(
                    100,
                    &[("sub", covered(Arc::new(DirSnapshot::new(stamp, [].into()))))],
                )
            };
            watches.get_mut(watch).unwrap().install_view_dir(view(0));
            let response = view(1);
            let prior = watches.get(watch).and_then(Watch::view_dir).map(|view| view.dir_hash());
            assert_eq!(prior, Some(response.dir_hash()));

            let mut out = StepOutput::default();
            graft(watch, root, &response, &mut tree, &mut watches, &mut out)
                .expect("the splice reaches the root");
            assert!(out.asks.is_empty(), "{:?}", out.asks);
            let view = watches.get(watch).and_then(Watch::view_dir).expect("the view");
            assert!(Arc::ptr_eq(view, &response), "the answer is the view, its stamps with it");
        }

        #[test]
        fn writes_view_at_target() {
            // No prior subtree at target ⇒ graft splices wholesale, and every entry it applied is
            // new.
            let (mut tree, mut watches, root, watch) = anchor(ClassSet::STRUCTURE);
            let response = dir_snapshot_nested_at(100, &[("a.rs", leaf(EntryKind::File, 1))]);

            let mut out = StepOutput::default();
            let commit = graft(watch, root, &response, &mut tree, &mut watches, &mut out)
                .expect("the splice reaches the root");
            assert_eq!(commit.diff, Diff::all_created(&response));
            assert_eq!(commit.prior, PriorView::Nothing, "the view held nothing at the root");
            let live = watches.get(watch).unwrap();
            assert!(live.view().is_some());
            let view = live.view().unwrap();
            let TreeSnapshot::Dir(listing) = view else {
                panic!("expected Dir snapshot");
            };
            assert_eq!(listing.dir_hash(), response.dir_hash());
        }

        #[test]
        fn watches_no_symlink_or_special_leaf() {
            // A per-file watch watches its regular file; then the file is replaced by a FIFO, beside
            // a symlink and a new regular file. The replaced file gives its watch back, the new file
            // takes one, and the FIFO and the symlink take none.
            let (mut tree, mut watches, root, watch) = anchor(ClassSet::CONTENT);
            let mut graft_response = |tree: &mut Tree, response| {
                let mut out = StepOutput::default();
                graft(watch, root, &response, tree, &mut watches, &mut out)
                    .expect("the splice reaches the root");
                out
            };
            let first = graft_response(
                &mut tree,
                dir_snapshot_nested_at(100, &[("f", leaf(EntryKind::File, 1))]),
            );
            let file = tree.find(root, "f").expect("the regular file's slot");
            assert_eq!(asks(&tree, &first), [(file, Some(ClassSet::CONTENT))], "it takes a watch");

            let second = graft_response(
                &mut tree,
                dir_snapshot_nested_at(
                    100,
                    &[
                        ("f", leaf(EntryKind::Special, 2)),
                        ("l", leaf(EntryKind::Symlink, 3)),
                        ("r", leaf(EntryKind::File, 4)),
                    ],
                ),
            );
            let r = tree.find(root, "r").expect("a slot");
            assert_eq!(
                asks(&tree, &second),
                [(file, None), (r, Some(ClassSet::CONTENT))],
                "one watch given back, one taken"
            );
        }

        /// A commit asks for the kernel watch of what its answer lists: a listed directory at the
        /// watch's mask; a mount point — a directory its answer does not list, on another device
        /// than the listing that holds it — at no class, and only under a mask that hears its
        /// departure; a boundary on its listing's device at none.
        #[test]
        fn watches_a_mount_point_for_its_departure_alone() {
            let (mut tree, mut watches, root, structure) = anchor(ClassSet::STRUCTURE);
            let fs_root = tree.ensure_root();
            let other = tree.ensure_child(fs_root, "other").expect("a live /");
            let request =
                WatchRequest { events: ClassSet::CONTENT, ..anchor_request("other", "/other") };
            let mut content = Watch::requested(other, &request);
            let _ = content.materialize_anchor(ResourceKind::Dir);
            let content = watches.insert(&mut tree, content);
            let answer = || {
                dir_snapshot_nested_at(
                    100,
                    &[
                        ("listed", covered_at(2, &[])),
                        (
                            "mount",
                            ChildEntry::Dir(DirChild::Uncovered(FsIdentity::synthetic(3, 1))),
                        ),
                        ("rim", uncovered(4)),
                    ],
                )
            };

            let mut out = StepOutput::default();
            for (watch, root) in [(structure, root), (content, other)] {
                graft(watch, root, &answer(), &mut tree, &mut watches, &mut out)
                    .expect("the splice reaches the root");
            }
            let slot = |anchor, name| tree.find(anchor, name).expect("a slot the answer lists");
            assert_eq!(
                asks(&tree, &out),
                [
                    (slot(root, "listed"), Some(ClassSet::STRUCTURE)),
                    (slot(root, "mount"), Some(ClassSet::EMPTY)),
                    (slot(other, "listed"), Some(ClassSet::CONTENT)),
                ]
            );
        }

        /// An entry created under a directory the view already held is weighed against the listing
        /// that holds it, not the commit's own: under a listed directory on another device, as a
        /// chain's may be, a boundary on that device is no mount point, and a directory on a third
        /// is one.
        #[test]
        fn tells_a_mount_point_by_the_listing_that_holds_it() {
            let (mut tree, mut watches, root, watch) = anchor(ClassSet::STRUCTURE);
            let unlisted = |inode, device| {
                ChildEntry::Dir(DirChild::Uncovered(FsIdentity::synthetic(inode, device)))
            };
            let mut graft_held = |entries: &[(&str, ChildEntry)]| {
                let entries = entries.iter().map(|(name, entry)| ((*name).into(), entry.clone()));
                let stamp = DirMetadata::synthetic(UNIX_EPOCH, FsIdentity::synthetic(2, 1));
                let held = covered(Arc::new(DirSnapshot::new(stamp, entries.collect())));
                let mut out = StepOutput::default();
                graft(
                    watch,
                    root,
                    &dir_snapshot_nested_at(100, &[("held", held)]),
                    &mut tree,
                    &mut watches,
                    &mut out,
                )
                .expect("the splice reaches the root");
                out
            };
            graft_held(&[]);

            let out = graft_held(&[("mount", unlisted(3, 2)), ("rim", unlisted(4, 1))]);
            let mount = find_descendant(&tree, root, "held/mount").expect("the mount point's slot");
            assert_eq!(asks(&tree, &out), [(mount, Some(ClassSet::EMPTY))], "its watch alone");
        }

        /// A commit asks again for each slot at or under its target — the target's own included —
        /// whose object departed while its view kept the entry, at an equal hash too, by its claim
        /// and at the mask that claim holds; not for one under another target, one refused, or one
        /// only another watch's view claims.
        #[test]
        fn asks_again_for_the_departed_slots_its_view_still_shows() {
            let (mut tree, mut watches, root, watch) = anchor(ClassSet::STRUCTURE);
            let listing = || {
                dir_snapshot_nested_at(
                    2,
                    &[
                        ("below", covered_at(3, &[])),
                        ("refused", covered_at(4, &[])),
                        ("theirs", leaf(EntryKind::File, 5)),
                    ],
                )
            };
            let view = dir_snapshot_nested_at(
                1,
                &[
                    ("target", covered(listing())),
                    ("other", covered_at(6, &[("elsewhere", covered_at(7, &[]))])),
                ],
            );
            let mut seeded = StepOutput::default();
            graft(watch, root, &view, &mut tree, &mut watches, &mut seeded)
                .expect("the splice reaches the root");
            let slot =
                |relative| find_descendant(&tree, root, relative).expect("a slot the view holds");
            let [target, below, refused, theirs, elsewhere] =
                ["target", "target/below", "target/refused", "target/theirs", "other/elsewhere"]
                    .map(slot);
            let another = ClaimKey::Descendant(WatchId::default());
            crate::claim::claim_watch(&mut tree, theirs, another, ClassSet::CONTENT, &mut seeded);
            for departed in [target, below, theirs, elsewhere] {
                tree.depart(departed);
            }
            tree.refuse(refused);

            let mut out = StepOutput::default();
            graft(watch, target, &listing(), &mut tree, &mut watches, &mut out)
                .expect("the splice reaches the target");
            let claim = ClaimKey::Descendant(watch);
            assert_eq!(
                out.asks,
                BTreeMap::from([(target, smallvec![claim]), (below, smallvec![claim])])
            );
            let structure = Some(ClassSet::STRUCTURE);
            assert_eq!(asks(&tree, &out), [(target, structure), (below, structure)]);
        }

        #[test]
        fn emits_diagnostic_when_path_crosses_uncovered_intermediate() {
            // Setup: Tree has root → a → b (all live slots). The watch's view is anchored at root
            // with entry "a" stored as `DirChild::Uncovered(_)` (engine never observed below "a").
            // A probe response arrives for target `b`. The Tree gives the names a and b, but the
            // splice cannot navigate the *snapshot*'s coverage path — `prior.find_covered_dir("a")`
            // returns `None` because "a" is `Uncovered`, not `Covered` — so splice returns `None`.
            // Graft must emit Diagnostic::SpliceCrossedUncovered, apply no diff, AND keep the prior
            // view unchanged so the anchor-rooted invariant on `Watch::view` is preserved.
            let (mut tree, mut watches, root, watch) = anchor(ClassSet::STRUCTURE);
            let a = tree.ensure_child(root, "a").expect("test live parent");
            let b = tree.ensure_child(a, "b").expect("test live parent");

            let prior_current = dir_snapshot_nested_at(100, &[("a", uncovered(2))]);
            watches.get_mut(watch).unwrap().install_view_dir(Arc::clone(&prior_current));

            let response = dir_snapshot_nested_at(200, &[]);

            let mut out = StepOutput::default();
            let commit = graft(watch, b, &response, &mut tree, &mut watches, &mut out);
            assert!(commit.is_none(), "a splice that cannot reach its target applies nothing");

            let live = watches.get(watch).unwrap();
            assert!(
                out.diagnostics.contains(&Diagnostic::SpliceCrossedUncovered {
                    watch: live.reference(watch),
                    path: Some(LossyPath::from(Path::new("/root/a/b"))),
                }),
                "graft must emit SpliceCrossedUncovered when splice can't navigate the snapshot's \
                 coverage path through a `DirChild::Uncovered` intermediate",
            );

            let current_arc = live.view_dir().expect("expected Dir snapshot");
            assert!(
                Arc::ptr_eq(current_arc, &prior_current),
                "graft leaves Watch::view's Arc handle untouched on CrossedUncovered",
            );
        }

        /// A file made a directory under one inode number diffs as a delete and a create
        /// (`diff_same_name`), so the commit reaps the file's slot and claims a new one for the
        /// directory, and for what it lists: its identity alone would read the entry as unchanged.
        #[test]
        fn a_kind_flip_under_one_inode_claims_a_new_slot() {
            let (mut tree, mut watches, root, watch) = anchor(ClassSet::CONTENT);
            let prior_foo = tree.ensure_child(root, "foo").expect("test live parent");
            crate::claim::claim_watch(
                &mut tree,
                prior_foo,
                crate::model::ClaimKey::Descendant(watch),
                ClassSet::CONTENT,
                &mut StepOutput::default(),
            );
            let prior_current = dir_snapshot_nested_at(100, &[("foo", leaf(EntryKind::File, 42))]);
            watches.get_mut(watch).unwrap().install_view_dir(Arc::clone(&prior_current));
            // A directory's identity is its listing's root metadata: stamped with the file's inode.
            let nested_subtree = covered_at(42, &[("nested.rs", leaf(EntryKind::File, 99))]);
            let response = dir_snapshot_nested_at(200, &[("foo", nested_subtree)]);
            let prior_foo_child = prior_current.entries().get("foo").unwrap();
            let new_foo_child = response.entries().get("foo").unwrap();
            assert_eq!(prior_foo_child.fs_id().inode(), new_foo_child.fs_id().inode());
            assert_eq!(prior_foo_child.fs_id().device(), new_foo_child.fs_id().device());
            assert_ne!(
                prior_foo_child.kind(),
                new_foo_child.kind(),
                "premise: a file and a directory at the same inode",
            );

            let mut out = StepOutput::default();
            graft(watch, root, &response, &mut tree, &mut watches, &mut out)
                .expect("the splice reaches the root");

            let new_foo = tree
                .find(root, "foo")
                .expect("graft must materialise a Tree slot at the post-graft target");
            assert_ne!(
                new_foo, prior_foo,
                "kind-flip must reap the prior slot and allocate a fresh-generation one",
            );
            assert!(
                tree.get(prior_foo).is_none(),
                "prior File slot must be reaped after kind flip"
            );

            assert!(
                tree.get(new_foo).is_some_and(crate::model::Resource::is_claimed),
                "new Dir slot must carry the watch's descendant claim",
            );
            assert!(
                asks(&tree, &out).contains(&(new_foo, Some(ClassSet::CONTENT))),
                "the new Dir slot's watch must be asked for"
            );
            let nested = tree
                .find(new_foo, "nested.rs")
                .expect("descendant `nested.rs` must be materialised");
            assert!(
                tree.get(nested).is_some_and(crate::model::Resource::is_claimed),
                "a per-file watch claims what the new directory lists",
            );
        }
    }
}
