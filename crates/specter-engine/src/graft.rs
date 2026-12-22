//! A watch's view and the claims of its entries, moved together: a walk's first answer held whole,
//! a later one grafted onto the view, and the view let go.

use crate::claim::{claim_watch, release_watch};
use crate::model::{ClaimKey, HeldAnchor, Tree, TreeSnapshot, Watch, Watches, diff_tree};
use crate::output::StepOutput;
use smallvec::SmallVec;
use specter_core::{
    ChildEntry, ClassSet, Diagnostic, Diff, DirChild, DirSnapshot, EntryPath, LossyPath,
    ResourceId, ResourceKind, WatchId, WindowOrigin,
};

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

/// Claim for `watch` the kernel watch of each entry `listing` holds that takes one ([`watched_as`]),
/// at its slot under `dir`, the listing's own, made where the Tree holds none: an entry that holds
/// no watch takes no slot. Inverse of [`release_listed`].
fn claim_listed(
    listing: &DirSnapshot, watch: &Watch, id: WatchId, dir: ResourceId, tree: &mut Tree,
    out: &mut StepOutput,
) {
    let key = ClaimKey::Descendant(id);
    for (name, entry) in listing.entries() {
        let Some(mask) = watched_as(watch, listing, entry) else {
            continue;
        };
        let resource = tree.ensure_child(dir, name).expect("the listing's own slot is live");
        claim_watch(tree, resource, key, mask, out);
        if let ChildEntry::Dir(DirChild::Covered(below)) = entry {
            claim_listed(below, watch, id, resource, tree, out);
        }
    }
}

/// Give back the [`ClaimKey::Descendant`] claim `watch` holds at each entry `listing` holds, at its
/// slot under `dir`, the listing's own, and reap each slot nothing holds any more. Like
/// [`release_deleted`], it reads the slot's claims, never [`watched_as`].
fn release_listed(
    listing: &DirSnapshot, watch: WatchId, dir: ResourceId, tree: &mut Tree, out: &mut StepOutput,
) {
    let key = ClaimKey::Descendant(watch);
    for (name, entry) in listing.entries() {
        let Some(resource) = tree.find(dir, name) else {
            continue;
        };
        release_watch(tree, resource, key, out);
        // A slot that went had no child, so nothing below it holds a claim. Under one that stands,
        // the last reap below it may take it and `dir` with it, their claims given back first: the
        // entries after this one then find no slot, and hold none.
        if !tree.try_reap(resource)
            && let ChildEntry::Dir(DirChild::Covered(below)) = entry
        {
            release_listed(below, watch, resource, tree, out);
        }
    }
}

/// Hold `answer`, a walk's answer at the anchor, as the view of `id`, a watch that holds none: claim
/// the watch of each entry it lists ([`claim_listed`]), and install it whole
/// ([`Watch::install_view`]). With no view the watch holds no claim under its anchor, so none is
/// let go and none asks again.
///
/// Returns what opens the window again: where the answer shows any entry, each is seen for the first
/// time and none could have been announced, so the anchor's appearance does ([`Watch::appearance`]).
/// One that shows none leaves the window as it is, open since the anchor's hold.
#[must_use]
pub(crate) fn hold_view(
    id: WatchId, answer: TreeSnapshot, tree: &mut Tree, watches: &mut Watches, out: &mut StepOutput,
) -> Option<WindowOrigin> {
    let watch = watches.get_mut(id)?;
    if let TreeSnapshot::Dir(listing) = &answer {
        claim_listed(listing, watch, id, watch.anchor(), tree, out);
    }
    // Asked before the install, which sets a baseline never set: asked after it, a watch's first
    // read would have it wait for quiet over the tree it attached over.
    let origin = if answer.is_empty() { None } else { watch.appearance() };
    watch.install_view(answer);
    origin
}

/// Give back every claim `watch` holds under `anchor`, its anchor's slot, as `held` goes, with the
/// object at the anchor or with the watch: the entries of its view are those claims' membership
/// ([`release_listed`]). There are none where no read has read that object, or where it is a file.
pub(crate) fn release_view(
    held: &HeldAnchor, watch: WatchId, anchor: ResourceId, tree: &mut Tree, out: &mut StepOutput,
) {
    if let Some(TreeSnapshot::Dir(listing)) = held.view() {
        release_listed(listing, watch, anchor, tree, out);
    }
}

/// What a commit moved in its watch's view, at its walk's root: what the view held there, and what
/// the answer shows over it.
#[derive(Debug)]
pub(crate) struct Commit {
    pub(crate) prior: TreeSnapshot,
    pub(crate) diff: Diff,
}

/// Give back the [`ClaimKey::Descendant`] claim `watch` holds at each entry `diff` deleted or renamed
/// away, relative paths under `base`, and reap each slot nothing holds any more.
///
/// A release reads the slot's claims, never [`watched_as`]: what the watch holds there is given back,
/// so no change in what an install would decide — what the name holds since, or a rule that moved —
/// can strand a kernel watch. An entry the watch asked no watch for has nothing to give back: a slot
/// the Tree holds at its name is another holder's, which the reap leaves.
fn release_deleted(
    diff: &Diff, watch: WatchId, base: ResourceId, tree: &mut Tree, out: &mut StepOutput,
) {
    let key = ClaimKey::Descendant(watch);
    // Reversed, the chain yields every `renamed.from` and then every `deleted`, each list staged
    // depth-first with a directory before its entries, so a child goes before its parent. That spares
    // [`Tree::try_reap`] its cascade, nothing more: the cascade reaps a parent its last child let
    // go in any order.
    let deleted = diff.deleted.iter().chain(diff.renamed.iter().map(|r| &r.from));
    for entry in deleted.rev() {
        if let Some(resource) = tree.find_descendant(base, &entry.relative) {
            release_watch(tree, resource, key, out);
            tree.try_reap(resource);
        }
    }
}

/// Claim for `watch` the kernel watch of each entry `diff` created or renamed to that holds one, as
/// `answer` lists it ([`watched_as`]), at its slot under `base`, made where the Tree holds none: an
/// entry that holds no watch takes no slot. `answer` is the walk's answer at `base`, its root's slot,
/// which graft found live: every slot made lies below it. Each listing on an entry's way is asked
/// before its slot is made, so an entry `answer` does not list makes none; a diff made over `answer`
/// lists no such entry.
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
        let (parent, name) = entry.relative.split_name();
        while frames.last().is_some_and(|&(path, ..)| path != parent) {
            frames.pop();
        }
        let (dir, listing) = match frames.last() {
            Some(&(_, dir, listing)) => (dir, listing),
            // The answer's listings and the Tree's slots descended together by the names above the
            // entry's own, each slot made where the Tree holds none: an entry that comes before its
            // directory's own, a rename's, makes that directory's slot, which the directory's entry
            // claims at its turn. The frame is kept for the entries after it.
            None => {
                let (mut dir, mut listing) = (base, answer);
                let mut above = entry.relative.segments();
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
        let Some(mask) = watched_as(watch, listing, read) else {
            continue;
        };
        let resource = tree.ensure_child(dir, name).expect("the commit's root is live");
        claim_watch(tree, resource, key, mask, out);
        if let ChildEntry::Dir(DirChild::Covered(below)) = read {
            frames.push((entry.relative.as_str(), resource, below));
        }
    }
}

/// Ask again for the watch of each slot at or under `base` the Tree holds departed — its object left
/// its name, or an overflow lost word of it — while `watch`'s view kept the entry: a commit that
/// still shows it claims it again, at the mask it holds there, and the slot's mark is what asks
/// ([`Tree::claim`]). Identity cannot tell two objects under one name apart where the file system
/// hands a freed inode number back, so an entry made again diffs as modified, or not at all, and no
/// claim of it leaves or arrives. The anchor is no entry of the view: a hold in doubt asks for its
/// watch ([`crate::Engine::descend`]).
fn claim_departed(watch: WatchId, base: ResourceId, tree: &mut Tree, out: &mut StepOutput) {
    let key = ClaimKey::Descendant(watch);
    let departed: SmallVec<[(ResourceId, ClassSet); 4]> = tree
        .departed()
        .filter(|&resource| resource == base || tree.ancestors(resource).any(|above| above == base))
        .filter_map(|resource| Some((resource, *tree.get(resource)?.claims().get(&key)?)))
        .collect();
    for (resource, mask) in departed {
        claim_watch(tree, resource, key, mask, out);
    }
}

/// Graft `answer`, a walk's answer at `root`, onto `id`'s view: splice it in, whatever its hash
/// ([`TreeSnapshot::splice`]); bring the claims under the root's slot to the view — the entries it
/// dropped release theirs ([`release_deleted`]), those it added claim theirs as it lists them
/// ([`claim_created`]), and those it still shows that the Tree holds departed ask again
/// ([`claim_departed`]); and install the view ([`Watch::install_view`]). A file anchor's view lists
/// no entry, and has no claim to bring.
///
/// Returns what it moved; `None` where the watch holds no view, the view no place for the answer,
/// or the Tree no slot, which changes nothing.
#[must_use]
pub(crate) fn graft(
    id: WatchId, root: &EntryPath, answer: &TreeSnapshot, tree: &mut Tree, watches: &mut Watches,
    out: &mut StepOutput,
) -> Option<Commit> {
    let watch = watches.get_mut(id)?;
    // Before any release or claim, so an answer the view holds no place for leaves the Tree as it
    // is. The root's slot is found, never made: the root is the anchor, or a directory the view lists
    // as read, whose slot its watch's claim holds.
    let Some(((view, prior), base)) = watch
        .view()
        .and_then(|view| view.splice(root, answer))
        .zip(tree.find_descendant(watch.anchor(), root))
    else {
        out.diagnostics.push(Diagnostic::SpliceCrossedUncovered {
            watch: watch.reference(id),
            path: LossyPath::from(&*root.under(watch.path())),
        });
        return None;
    };
    // At the root's slot, the base of every release and claim, so no entry walks the path to it
    // again.
    let diff = diff_tree(&prior, answer);
    if let TreeSnapshot::Dir(listing) = answer {
        // Releases before claims: a name whose kind changed is a delete and a create of one segment,
        // and the release reaps the old slot, so the claim takes a fresh one; claimed first, the
        // release would then let the new watch go. The departed slots come last, once they are the
        // entries the view still shows.
        release_deleted(&diff, id, base, tree, out);
        claim_created(&diff, watch, id, base, listing, tree, out);
        claim_departed(id, base, tree, out);
    }
    watch.install_view(view);
    Some(Commit { prior, diff })
}

#[cfg(test)]
mod tests {
    use super::release_deleted;
    use crate::model::{Tree, Watch, Watches};
    use crate::output::StepOutput;
    use crate::testkit::{PRESSURE, anchor_request, asks};
    use smallvec::smallvec;
    use specter_core::testkit::{covered_at, dir_snapshot_nested_at, entry_path, leaf};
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
        let _ = watch.hold_anchor(ResourceKind::Dir);
        let watch = watches.insert(&mut tree, watch);
        (tree, watches, resource, watch)
    }

    mod claim_listed {
        use super::*;
        use crate::graft::claim_listed;
        use specter_core::testkit::{denied, uncovered};
        use specter_core::{ChildEntry, DirChild};

        /// A mask that hears listings alone asks for the directory's watch, and not for the file's,
        /// which takes no slot.
        #[test]
        fn a_structure_only_watch_claims_directories_alone() {
            let (mut tree, watches, root, watch) = anchor(ClassSet::STRUCTURE);
            let answer = dir_snapshot_nested_at(
                100,
                &[("a.rs", leaf(EntryKind::File, 1)), ("sub", covered_at(2, &[]))],
            );

            let mut out = StepOutput::default();
            claim_listed(&answer, watches.get(watch).unwrap(), watch, root, &mut tree, &mut out);
            assert_eq!(tree.find(root, "a.rs"), None, "the Leaf asks no watch, and takes no slot");
            let sub = tree.find(root, "sub").expect("a slot for the Dir");
            assert_eq!(
                asks(&tree, &out),
                [(sub, Some(ClassSet::STRUCTURE))],
                "the Dir's watch alone"
            );
        }

        /// A first read claims each entry that holds a watch, in the listing that holds it, at a
        /// slot of its own made in the listing's order, and takes a slot for no other: neither the
        /// symlink `z` nor `locked`, a directory the walk could not read, holds a watch.
        #[test]
        fn a_first_read_takes_a_slot_for_each_entry_it_claims_and_no_other() {
            let (mut tree, watches, root, watch) = anchor(ClassSet::CONTENT);
            let d = covered_at(
                2,
                &[
                    ("e", covered_at(3, &[("f", leaf(EntryKind::File, 4))])),
                    ("g", leaf(EntryKind::File, 5)),
                ],
            );
            let answer = dir_snapshot_nested_at(
                100,
                &[
                    ("d", d),
                    ("h", leaf(EntryKind::File, 6)),
                    ("locked", denied(7)),
                    ("z", leaf(EntryKind::Symlink, 8)),
                ],
            );

            let mut out = StepOutput::default();
            claim_listed(&answer, watches.get(watch).unwrap(), watch, root, &mut tree, &mut out);
            let claimed = ["d", "d/e", "d/e/f", "d/g", "h"].map(|relative| {
                tree.find_descendant(root, &entry_path(relative)).expect("the entry's slot")
            });
            assert_eq!(
                asks(&tree, &out),
                claimed.map(|slot| (slot, Some(ClassSet::CONTENT))),
                "each asked for, by the slot it took"
            );
            assert_eq!(tree.len(), 2 + claimed.len(), "`/` and `/root`, and no other beside them");
        }

        /// A listed directory is asked for at the watch's mask; a mount point — a directory its
        /// answer does not list, on another device than the listing that holds it — at no class,
        /// and only under a mask that hears its departure; and a boundary on its listing's device
        /// not at all.
        #[test]
        fn watches_a_mount_point_for_its_departure_alone() {
            let answer = dir_snapshot_nested_at(
                100,
                &[
                    ("listed", covered_at(2, &[])),
                    ("mount", ChildEntry::Dir(DirChild::Uncovered(FsIdentity::synthetic(3, 1)))),
                    ("rim", uncovered(4)),
                ],
            );
            for (events, mount) in
                [(ClassSet::STRUCTURE, Some(ClassSet::EMPTY)), (ClassSet::CONTENT, None)]
            {
                let (mut tree, watches, root, watch) = anchor(events);
                let mut out = StepOutput::default();
                let live = watches.get(watch).unwrap();
                claim_listed(&answer, live, watch, root, &mut tree, &mut out);
                let slot = |name| tree.find(root, name).expect("a slot the answer lists");
                let mut asked = vec![(slot("listed"), Some(events))];
                asked.extend(mount.map(|mask| (slot("mount"), Some(mask))));
                assert_eq!(asks(&tree, &out), asked, "{events:?}");
            }
        }
    }

    mod hold_view {
        use super::*;
        use crate::graft::hold_view;
        use crate::model::TreeSnapshot;
        use specter_core::testkit::{dir_snapshot, file_leaf};
        use specter_core::{LossyPath, WindowOrigin, WindowTrigger};
        use std::path::Path;

        /// A first answer is the view, whole. Where it shows any entry, a listing's or a file
        /// anchor's own, the window opens again at an anchor that appeared, by an event, and not at
        /// one the watch attached over; an empty listing shows none.
        #[test]
        fn opens_the_window_again_over_what_an_appearance_shows() {
            let listing = TreeSnapshot::Dir(dir_snapshot(&[("a", EntryKind::File, 1)]));
            let file = TreeSnapshot::File(file_leaf(EntryKind::File, 1));
            let empty = TreeSnapshot::Dir(dir_snapshot(&[]));
            let appearance = WindowOrigin {
                by: WindowTrigger::Event,
                path: Some(LossyPath::from(Path::new("/root"))),
            };
            for (answer, appeared, origin) in [
                (&listing, true, Some(&appearance)),
                (&file, true, Some(&appearance)),
                (&empty, true, None),
                (&listing, false, None),
                (&file, false, None),
            ] {
                let mut tree = Tree::default();
                let mut watches = Watches::default();
                let fs_root = tree.ensure_root();
                let resource = tree.ensure_child(fs_root, "root").expect("a live /");
                let mut watch = Watch::requested(resource, &anchor_request("root", "/root"));
                if appeared {
                    watch.note_incomplete();
                }
                let _ = watch.hold_anchor(answer.kind());
                let watch = watches.insert(&mut tree, watch);

                let mut out = StepOutput::default();
                let opened = hold_view(watch, answer.clone(), &mut tree, &mut watches, &mut out);
                assert_eq!(opened.as_ref(), origin, "appeared: {appeared}, over {answer:?}");
                assert_eq!(watches.get(watch).and_then(Watch::view), Some(answer));
            }
        }
    }

    mod claim_created {
        use super::*;
        use crate::graft::claim_created;
        use crate::model::ClaimKey;
        use specter_core::diff_dir_pair;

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
                    relative: entry_path("foo"),
                    kind: EntryKind::Dir,
                    fs_id: FsIdentity::synthetic(1, 0),
                }],
                created: smallvec![EntryRef {
                    relative: entry_path("foo"),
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
                .map(|relative| {
                    tree.find_descendant(root, &entry_path(relative)).expect("the entry's slot")
                })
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
                    relative: entry_path("sub"),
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
        fn a_file_deletion_releases_its_watch() {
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
                    relative: entry_path("a.rs"),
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
            // install puts a kernel watch. The release gives the file's claim back all the same, or
            // it, the slot and its kernel watch would stay for the daemon's lifetime.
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
            let _ = watch.hold_anchor(ResourceKind::Dir);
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
            tree.bind(leaf, ResourceKind::Dir);

            let diff = Diff {
                deleted: smallvec![EntryRef {
                    relative: entry_path("current"),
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

    mod release_view {
        use super::*;
        use crate::graft::{hold_view, release_view};
        use crate::model::{ClaimKey, TreeSnapshot};

        /// A view let go gives back its watch's claim at each slot it holds, `d/e` below `d`, and
        /// reaps both; it passes `d/f`, a file that holds no slot, and leaves `g` the slot another
        /// watch's claim holds.
        #[test]
        fn gives_back_its_claims_at_every_depth_and_leaves_another_watchs_slot() {
            let (mut tree, mut watches, root, watch) = anchor(ClassSet::STRUCTURE);
            let d = covered_at(2, &[("e", covered_at(3, &[])), ("f", leaf(EntryKind::File, 4))]);
            let view = dir_snapshot_nested_at(100, &[("d", d), ("g", leaf(EntryKind::File, 5))]);
            let view = TreeSnapshot::Dir(view);
            let mut seeded = StepOutput::default();
            let _ = hold_view(watch, view, &mut tree, &mut watches, &mut seeded);
            let d = tree.find(root, "d").expect("the listed directory's slot");
            let e = tree.find(d, "e").expect("the slot of the directory it lists");
            let g = tree.ensure_child(root, "g").expect("a live /root");
            let another = ClaimKey::Descendant(WatchId::default());
            crate::claim::claim_watch(&mut tree, g, another, ClassSet::CONTENT, &mut seeded);

            let mut out = StepOutput::default();
            let held = watches.get(watch).and_then(Watch::held).expect("it holds its anchor");
            release_view(held, watch, root, &mut tree, &mut out);
            assert_eq!(asks(&tree, &out), [(d, None), (e, None)], "the view's two watches let go");
            assert_eq!(tree.find(root, "g"), Some(g), "another watch's slot stands");
            assert_eq!(tree.len(), 3, "`/`, `/root` and `g`, and no other beside them");
        }
    }

    mod graft {
        use super::*;
        use crate::graft::{graft, hold_view};
        use crate::model::{ClaimKey, TreeSnapshot};
        use specter_core::testkit::{covered, uncovered};
        use specter_core::{
            ChildEntry, Diagnostic, DirChild, DirMetadata, DirSnapshot, EntryPath, LossyPath,
        };
        use std::collections::BTreeMap;
        use std::path::Path;
        use std::sync::Arc;
        use std::time::{Duration, UNIX_EPOCH};

        /// An answer whose entries the view holds is installed for its stamps — here a listing below
        /// the root whose stamp moved with no net change — and asks for no watch.
        #[test]
        fn installs_the_stamps_of_an_answer_whose_entries_the_view_holds() {
            let (mut tree, mut watches, _, watch) = anchor(ClassSet::STRUCTURE);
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
            watches.get_mut(watch).unwrap().install_view(TreeSnapshot::Dir(view(0)));
            let answer = view(1);
            let prior = watches.get(watch).and_then(Watch::view_dir).map(|view| view.dir_hash());
            assert_eq!(prior, Some(answer.dir_hash()));

            let mut out = StepOutput::default();
            let taken = TreeSnapshot::Dir(Arc::clone(&answer));
            graft(watch, &EntryPath::BASE, &taken, &mut tree, &mut watches, &mut out)
                .expect("the splice reaches the root");
            assert!(out.asks.is_empty(), "{:?}", out.asks);
            let view = watches.get(watch).and_then(Watch::view_dir).expect("the view");
            assert!(Arc::ptr_eq(view, &answer), "the answer is the view, its stamps with it");
        }

        #[test]
        fn watches_no_symlink_or_special_leaf() {
            // A watch that hears files watches its regular file; then the file is replaced by a FIFO,
            // beside a symlink and a new regular file. The replaced file gives its watch back, the
            // new file takes one, and the FIFO and the symlink take none.
            let (mut tree, mut watches, root, watch) = anchor(ClassSet::CONTENT);
            let view = dir_snapshot_nested_at(100, &[("f", leaf(EntryKind::File, 1))]);
            let mut first = StepOutput::default();
            let _ = hold_view(watch, TreeSnapshot::Dir(view), &mut tree, &mut watches, &mut first);
            let file = tree.find(root, "f").expect("the regular file's slot");
            assert_eq!(asks(&tree, &first), [(file, Some(ClassSet::CONTENT))], "it takes a watch");

            let answer = TreeSnapshot::Dir(dir_snapshot_nested_at(
                100,
                &[
                    ("f", leaf(EntryKind::Special, 2)),
                    ("l", leaf(EntryKind::Symlink, 3)),
                    ("r", leaf(EntryKind::File, 4)),
                ],
            ));
            let mut second = StepOutput::default();
            graft(watch, &EntryPath::BASE, &answer, &mut tree, &mut watches, &mut second)
                .expect("the splice reaches the root");
            let r = tree.find(root, "r").expect("a slot");
            assert_eq!(
                asks(&tree, &second),
                [(file, None), (r, Some(ClassSet::CONTENT))],
                "one watch given back, one taken"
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
            let holding = |entries: &[(&str, ChildEntry)]| {
                let entries = entries.iter().map(|(name, entry)| ((*name).into(), entry.clone()));
                let stamp = DirMetadata::synthetic(UNIX_EPOCH, FsIdentity::synthetic(2, 1));
                let held = covered(Arc::new(DirSnapshot::new(stamp, entries.collect())));
                TreeSnapshot::Dir(dir_snapshot_nested_at(100, &[("held", held)]))
            };
            let mut seeded = StepOutput::default();
            let _ = hold_view(watch, holding(&[]), &mut tree, &mut watches, &mut seeded);

            let answer = holding(&[("mount", unlisted(3, 2)), ("rim", unlisted(4, 1))]);
            let mut out = StepOutput::default();
            graft(watch, &EntryPath::BASE, &answer, &mut tree, &mut watches, &mut out)
                .expect("the splice reaches the root");
            let mount = tree
                .find_descendant(root, &entry_path("held/mount"))
                .expect("the mount point's slot");
            assert_eq!(asks(&tree, &out), [(mount, Some(ClassSet::EMPTY))], "its watch alone");
        }

        /// A commit asks again for each slot at or under its root — the root's own included — whose
        /// object departed while its view kept the entry, at an equal hash too, by its claim and at
        /// the mask that claim holds; not for one under another root, one refused, or one only
        /// another watch's view claims.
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
                    ("sub", covered(listing())),
                    ("other", covered_at(6, &[("elsewhere", covered_at(7, &[]))])),
                ],
            );
            let view = TreeSnapshot::Dir(view);
            let mut seeded = StepOutput::default();
            let _ = hold_view(watch, view, &mut tree, &mut watches, &mut seeded);
            let slot = |relative| {
                tree.find_descendant(root, &entry_path(relative)).expect("a slot the view holds")
            };
            let [sub, below, refused, elsewhere] =
                ["sub", "sub/below", "sub/refused", "other/elsewhere"].map(slot);
            let theirs = tree.ensure_child(sub, "theirs").expect("a live sub");
            let another = ClaimKey::Descendant(WatchId::default());
            crate::claim::claim_watch(&mut tree, theirs, another, ClassSet::CONTENT, &mut seeded);
            for departed in [sub, below, theirs, elsewhere] {
                tree.depart(departed);
            }
            let _ = tree.refuse(refused, PRESSURE);

            let mut out = StepOutput::default();
            let answer = TreeSnapshot::Dir(listing());
            graft(watch, &entry_path("sub"), &answer, &mut tree, &mut watches, &mut out)
                .expect("the splice reaches the root");
            let claim = ClaimKey::Descendant(watch);
            assert_eq!(
                out.asks,
                BTreeMap::from([(sub, smallvec![claim]), (below, smallvec![claim])])
            );
            let structure = Some(ClassSet::STRUCTURE);
            assert_eq!(asks(&tree, &out), [(sub, structure), (below, structure)]);
        }

        /// An answer the view holds no place for moves nothing and is said, by its root's path: one
        /// read below a directory the view holds no listing of, though the Tree holds a slot there;
        /// and, over no view, one read at the anchor or below it.
        #[test]
        fn refuses_an_answer_its_view_holds_no_place_for() {
            let (mut tree, mut watches, root, watch) = anchor(ClassSet::STRUCTURE);
            let a = tree.ensure_child(root, "a").expect("a live /root");
            let _ = tree.ensure_child(a, "b").expect("a live a");
            let answer = TreeSnapshot::Dir(dir_snapshot_nested_at(200, &[]));
            let mut refused = |relative: &str, view: Option<TreeSnapshot>| {
                if let Some(view) = &view {
                    watches.get_mut(watch).unwrap().install_view(view.clone());
                }
                let mut out = StepOutput::default();
                let root = entry_path(relative);
                let commit = graft(watch, &root, &answer, &mut tree, &mut watches, &mut out);
                assert!(commit.is_none(), "{commit:?}");
                assert!(out.asks.is_empty(), "{:?}", out.asks);
                let live = watches.get(watch).unwrap();
                assert_eq!(
                    out.diagnostics[..],
                    [Diagnostic::SpliceCrossedUncovered {
                        watch: live.reference(watch),
                        path: LossyPath::from(&*root.under(Path::new("/root"))),
                    }]
                );
                assert_eq!(live.view(), view.as_ref(), "the view as it was");
            };

            refused("", None);
            refused("a/b", None);
            let unlisted = dir_snapshot_nested_at(100, &[("a", uncovered(2))]);
            refused("a/b", Some(TreeSnapshot::Dir(unlisted)));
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
            let prior = TreeSnapshot::Dir(Arc::clone(&prior_current));
            watches.get_mut(watch).unwrap().install_view(prior);
            // A directory's identity is its listing's root metadata: stamped with the file's inode.
            let nested_subtree = covered_at(42, &[("nested.rs", leaf(EntryKind::File, 99))]);
            let answer = dir_snapshot_nested_at(200, &[("foo", nested_subtree)]);
            let prior_foo_child = prior_current.entries().get("foo").unwrap();
            let new_foo_child = answer.entries().get("foo").unwrap();
            assert_eq!(prior_foo_child.fs_id().inode(), new_foo_child.fs_id().inode());
            assert_eq!(prior_foo_child.fs_id().device(), new_foo_child.fs_id().device());
            assert_ne!(
                prior_foo_child.kind(),
                new_foo_child.kind(),
                "premise: a file and a directory at the same inode",
            );

            let answer = TreeSnapshot::Dir(answer);
            let mut out = StepOutput::default();
            graft(watch, &EntryPath::BASE, &answer, &mut tree, &mut watches, &mut out)
                .expect("the splice reaches the root");

            let new_foo = tree
                .find(root, "foo")
                .expect("graft must materialise a Tree slot for the directory `foo` holds now");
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
                "a watch that hears files claims what the new directory lists",
            );
        }
    }
}
