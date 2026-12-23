//! A watch's view and the claims of its entries, moved together: a walk's first answer held whole,
//! a later one grafted onto the view, and the view let go.

use crate::Engine;
use crate::claim::{claim_watch, release_watch};
use crate::step::Step;
use crate::tree::{ClaimKey, Tree};
use crate::watch::{HeldAnchor, TreeSnapshot, Watch, diff_tree};
use smallvec::SmallVec;
use specter_core::{
    ChildEntry, ClassSet, Diff, DirChild, DirSnapshot, EntryPath, ResourceId, ResourceKind,
    WatchId, WindowOrigin,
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
            (regular && watch.seat.events.intersects(ClassSet::CONTENT | ClassSet::METADATA))
                .then_some(watch.seat.events)
        }
        ChildEntry::Dir(DirChild::Covered(_)) => Some(watch.seat.events),
        ChildEntry::Dir(DirChild::Uncovered(fs_id)) => {
            let mount = fs_id.device() != listing.root_metadata().fs_id().device();
            (mount && watch.seat.events.contains(ClassSet::STRUCTURE)).then_some(ClassSet::EMPTY)
        }
        ChildEntry::Dir(DirChild::Denied(_)) => None,
    }
}

/// Claim for `watch` the kernel watch of each entry `listing` holds that takes one ([`watched_as`]),
/// at its slot under `dir`, the listing's own, made where the Tree holds none: an entry that holds
/// no watch takes no slot. Inverse of [`release_listed`].
fn claim_listed(
    listing: &DirSnapshot, watch: &Watch, id: WatchId, dir: ResourceId, tree: &mut Tree,
    step: &mut Step,
) {
    let key = ClaimKey::Descendant(id);
    for (name, entry) in listing.entries() {
        let Some(mask) = watched_as(watch, listing, entry) else {
            continue;
        };
        let resource = tree.ensure_child(dir, name).expect("the listing's own slot is live");
        claim_watch(tree, resource, key, mask, step);
        if let ChildEntry::Dir(DirChild::Covered(below)) = entry {
            claim_listed(below, watch, id, resource, tree, step);
        }
    }
}

/// Give back the [`ClaimKey::Descendant`] claim `watch` holds at each entry `listing` holds, at its
/// slot under `dir`, the listing's own, and reap each slot nothing holds any more. Like
/// [`release_deleted`], it reads the slot's claims, never [`watched_as`].
fn release_listed(
    listing: &DirSnapshot, watch: WatchId, dir: ResourceId, tree: &mut Tree, step: &mut Step,
) {
    let key = ClaimKey::Descendant(watch);
    for (name, entry) in listing.entries() {
        let Some(resource) = tree.find(dir, name) else {
            continue;
        };
        release_watch(tree, resource, key, step);
        // A slot that went had no child, so nothing below it holds a claim. Under one that stands,
        // the last reap below it may take it and `dir` with it, their claims given back first: the
        // entries after this one then find no slot, and hold none.
        if !tree.try_reap(resource)
            && let ChildEntry::Dir(DirChild::Covered(below)) = entry
        {
            release_listed(below, watch, resource, tree, step);
        }
    }
}

/// Give back every claim `watch` holds under `anchor`, its anchor's slot, as `held` goes, with the
/// object at the anchor or with the watch: the entries of its view are those claims' membership
/// ([`release_listed`]). There are none where no read has read that object, or where it is a file.
pub(crate) fn release_view(
    held: &HeldAnchor, watch: WatchId, anchor: ResourceId, tree: &mut Tree, step: &mut Step,
) {
    if let Some(TreeSnapshot::Dir(listing)) = held.view() {
        release_listed(listing, watch, anchor, tree, step);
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
    diff: &Diff, watch: WatchId, base: ResourceId, tree: &mut Tree, step: &mut Step,
) {
    let key = ClaimKey::Descendant(watch);
    // Reversed, the chain yields every `renamed.from` and then every `deleted`, each list staged
    // depth-first with a directory before its entries, so a child goes before its parent. That spares
    // [`Tree::try_reap`] its cascade, nothing more: the cascade reaps a parent its last child let
    // go in any order.
    let deleted = diff.deleted.iter().chain(diff.renamed.iter().map(|r| &r.from));
    for entry in deleted.rev() {
        if let Some(resource) = tree.find_descendant(base, &entry.relative) {
            release_watch(tree, resource, key, step);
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
    tree: &mut Tree, step: &mut Step,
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
        claim_watch(tree, resource, key, mask, step);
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
fn claim_departed(watch: WatchId, base: ResourceId, tree: &mut Tree, step: &mut Step) {
    let key = ClaimKey::Descendant(watch);
    let departed: SmallVec<[(ResourceId, ClassSet); 4]> = tree
        .departed()
        .filter(|&resource| resource == base || tree.ancestors(resource).any(|above| above == base))
        .filter_map(|resource| Some((resource, *tree.get(resource)?.claims().get(&key)?)))
        .collect();
    for (resource, mask) in departed {
        claim_watch(tree, resource, key, mask, step);
    }
}

impl Engine {
    /// Hold `answer`, a walk's answer at the anchor, as the view of `id`, a watch that holds none:
    /// claim the watch of each entry it lists ([`claim_listed`]), and install it whole
    /// ([`crate::watch::WatchState::install_view`]). With no view the watch holds no claim under
    /// its anchor, so none is let go and none asks again.
    ///
    /// Returns what opens the window again: where the answer shows any entry, each is seen for the
    /// first time and none could have been announced, so the anchor's appearance does
    /// ([`crate::watch::Baseline::appearance`]). One that shows none leaves the window as it is,
    /// open since the anchor's hold.
    #[must_use]
    pub(crate) fn hold_view(
        &mut self, id: WatchId, answer: TreeSnapshot, step: &mut Step,
    ) -> Option<WindowOrigin> {
        let watch = self.watches.get(id)?;
        if let TreeSnapshot::Dir(listing) = &answer {
            claim_listed(listing, watch, id, watch.seat.anchor, &mut self.tree, step);
        }
        // Asked before the install, which sets a baseline never set: asked after it, a watch's first
        // read would have it wait for quiet over the tree it attached over.
        let origin = if answer.is_empty() {
            None
        } else {
            watch.state.baseline().appearance(&watch.seat.path)
        };
        self.lend(id, step, |state, _| state.install_view(answer));
        origin
    }

    /// Graft `answer`, a walk's answer at `root` that read all it was sent for, onto the view of
    /// `id`: splice it in, whatever its hash ([`TreeSnapshot::splice`]); bring the claims under the
    /// root's slot to the view — the entries it dropped release theirs ([`release_deleted`]), those
    /// it added claim theirs as it lists them ([`claim_created`]), and those it still shows that
    /// the Tree holds departed ask again ([`claim_departed`]); and install the view
    /// ([`crate::watch::WatchState::install_view`]). A file anchor's view lists no entry, and has
    /// no claim to bring.
    ///
    /// Returns what it moved; `None` where the watch holds no view, the view no place for the answer,
    /// or the Tree no slot, which changes nothing and says nothing: its caller's breach. A walk over
    /// no view is rooted at its anchor, whose answer is held whole ([`Self::hold_view`]), and nothing
    /// reaps a directory on the way to a walk's root while the walk runs, the watch's own claim
    /// holding each.
    #[must_use]
    pub(crate) fn graft(
        &mut self, id: WatchId, root: &EntryPath, answer: &TreeSnapshot, step: &mut Step,
    ) -> Option<Commit> {
        let Self { tree, watches, .. } = self;
        let watch = watches.get(id)?;
        // Before any release or claim, so an answer the view holds no place for leaves the Tree as
        // it is. The root's slot is found, never made: the root is the anchor, or a directory the
        // view lists as read, whose slot its watch's claim holds.
        let (view, prior) = watch.state.view()?.splice(root, answer)?;
        let base = tree.find_descendant(watch.seat.anchor, root)?;
        // At the root's slot, the base of every release and claim, so no entry walks the path to it
        // again.
        let diff = diff_tree(&prior, answer);
        if let TreeSnapshot::Dir(listing) = answer {
            // Releases before claims: a name whose kind changed is a delete and a create of one
            // segment, and the release reaps the old slot, so the claim takes a fresh one; claimed
            // first, the release would then let the new watch go. The departed slots come last, once
            // they are the entries the view still shows.
            release_deleted(&diff, id, base, tree, step);
            claim_created(&diff, watch, id, base, listing, tree, step);
            claim_departed(id, base, tree, step);
        }
        self.lend(id, step, |state, _| state.install_view(view));
        Some(Commit { prior, diff })
    }
}

#[cfg(test)]
mod tests {
    use super::{Commit, release_view};
    use crate::Engine;
    use crate::step::Step;
    use crate::testkit::{Harness, PRESSURE, anchor_request, asks};
    use crate::tree::ClaimKey;
    use crate::watch::{HeldAnchor, TreeSnapshot};
    use smallvec::smallvec;
    use specter_core::testkit::{covered_at, dir_snapshot_nested_at, entry_path, leaf, uncovered};
    use specter_core::{
        ChildEntry, ClassSet, DirChild, EntryKind, FsIdentity, ResourceId, ResourceKind, WatchId,
        WatchRequest, WindowOrigin,
    };
    use std::time::Instant;

    /// The engine, and its one watch: on the directory `/root`, which it holds and has read nothing
    /// of, its mask `events`. A mask that hears files (`content`, `metadata`) watches each regular
    /// file a read lists, one that hears listings alone (`structure`) the directories alone.
    fn holding(events: ClassSet) -> (Engine, WatchId) {
        let mut harness = Harness::new(["/root/"]);
        harness.attach(WatchRequest { events, ..anchor_request("w", "/root") });
        let watch = harness.watch("w").id();
        (harness.into_engine(), watch)
    }

    /// `watch` holds `answer`, a first read's, as its view ([`Engine::hold_view`]): what opens its
    /// window again, and the step.
    fn hold(
        engine: &mut Engine, watch: WatchId, answer: TreeSnapshot,
    ) -> (Option<WindowOrigin>, Step) {
        let mut step = Step::new(Instant::now());
        let origin = engine.hold_view(watch, answer, &mut step);
        (origin, step)
    }

    /// `answer`, a later read's at `root`, a path under the anchor, is committed to `watch`'s view
    /// ([`Engine::graft`]): what it moved, and the step.
    fn commit(
        engine: &mut Engine, watch: WatchId, root: &str, answer: &TreeSnapshot,
    ) -> (Option<Commit>, Step) {
        let mut step = Step::new(Instant::now());
        let commit = engine.graft(watch, &entry_path(root), answer, &mut step);
        (commit, step)
    }

    /// `watch`'s view is let go ([`release_view`]): the step.
    fn release(engine: &mut Engine, watch: WatchId) -> Step {
        let mut step = Step::new(Instant::now());
        let live = engine.watches.get(watch).expect("attached");
        let held = live.state.held().expect("it holds its anchor");
        release_view(held, watch, live.seat.anchor, &mut engine.tree, &mut step);
        step
    }

    /// The slot of the entry at `relative` under `watch`'s anchor; `None` where the Tree holds none.
    fn slot(engine: &Engine, watch: WatchId, relative: &str) -> Option<ResourceId> {
        let anchor = engine.watches.get(watch).expect("attached").seat.anchor;
        engine.tree.find_descendant(anchor, &entry_path(relative))
    }

    /// The listing of `entries` in the directory whose identity is `inode`, as a walk answers it.
    fn listing(inode: u64, entries: &[(&str, ChildEntry)]) -> TreeSnapshot {
        TreeSnapshot::Dir(dir_snapshot_nested_at(inode, entries))
    }

    mod hold_view {
        use super::*;
        use specter_core::testkit::{denied, dir_snapshot, file_leaf};
        use specter_core::{FsEvent, LossyPath, WindowTrigger};
        use std::path::Path;

        /// A mask that hears listings alone asks for the directory's watch, and not for the file's,
        /// which takes no slot.
        #[test]
        fn a_structure_only_watch_claims_directories_alone() {
            let (mut engine, watch) = holding(ClassSet::STRUCTURE);
            let answer =
                listing(100, &[("a.rs", leaf(EntryKind::File, 1)), ("sub", covered_at(2, &[]))]);

            let (_, step) = hold(&mut engine, watch, answer);

            assert_eq!(
                slot(&engine, watch, "a.rs"),
                None,
                "the Leaf asks no watch, and takes no slot"
            );
            let sub = slot(&engine, watch, "sub").expect("a slot for the Dir");
            assert_eq!(
                asks(&engine.tree, &step),
                [(sub, Some(ClassSet::STRUCTURE))],
                "the Dir's watch alone"
            );
        }

        /// A first read claims each entry that holds a watch, in the listing that holds it, at a
        /// slot of its own made in the listing's order, and takes a slot for no other: neither the
        /// symlink `z` nor `locked`, a directory the walk could not read, holds a watch.
        #[test]
        fn a_first_read_takes_a_slot_for_each_entry_it_claims_and_no_other() {
            let (mut engine, watch) = holding(ClassSet::CONTENT);
            let d = covered_at(
                2,
                &[
                    ("e", covered_at(3, &[("f", leaf(EntryKind::File, 4))])),
                    ("g", leaf(EntryKind::File, 5)),
                ],
            );
            let answer = listing(
                100,
                &[
                    ("d", d),
                    ("h", leaf(EntryKind::File, 6)),
                    ("locked", denied(7)),
                    ("z", leaf(EntryKind::Symlink, 8)),
                ],
            );

            let (_, step) = hold(&mut engine, watch, answer);

            let claimed = ["d", "d/e", "d/e/f", "d/g", "h"]
                .map(|relative| slot(&engine, watch, relative).expect("the entry's slot"));
            assert_eq!(
                asks(&engine.tree, &step),
                claimed.map(|slot| (slot, Some(ClassSet::CONTENT))),
                "each asked for, by the slot it took"
            );
            assert_eq!(
                engine.tree.len(),
                2 + claimed.len(),
                "`/` and `/root`, and no other beside them"
            );
        }

        /// A listed directory is asked for at the watch's mask; a mount point — a directory its
        /// answer does not list, on another device than the listing that holds it — at no class,
        /// and only under a mask that hears its departure; and a boundary on its listing's device
        /// not at all.
        #[test]
        fn watches_a_mount_point_for_its_departure_alone() {
            let answer = listing(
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
                let (mut engine, watch) = holding(events);

                let (_, step) = hold(&mut engine, watch, answer.clone());

                let slot = |name| slot(&engine, watch, name).expect("a slot the answer lists");
                let mut asked = vec![(slot("listed"), Some(events))];
                asked.extend(mount.map(|mask| (slot("mount"), Some(mask))));
                assert_eq!(asks(&engine.tree, &step), asked, "{events:?}");
            }
        }

        /// A first answer is the view, whole. Where it shows any entry, a listing's or a file
        /// anchor's own, the window opens again at an anchor that appeared, by an event, and not at
        /// one the watch attached over; an empty listing shows none.
        #[test]
        fn opens_the_window_again_over_what_an_appearance_shows() {
            let some = TreeSnapshot::Dir(dir_snapshot(&[("a", EntryKind::File, 1)]));
            let file = TreeSnapshot::File(file_leaf(EntryKind::File, 1));
            let empty = TreeSnapshot::Dir(dir_snapshot(&[]));
            let appearance = WindowOrigin {
                by: WindowTrigger::Event,
                path: Some(LossyPath::from(Path::new("/root"))),
            };
            for (answer, appeared, origin) in [
                (&some, true, Some(&appearance)),
                (&file, true, Some(&appearance)),
                (&empty, true, None),
                (&some, false, None),
                (&file, false, None),
            ] {
                let root = if answer.kind() == ResourceKind::Dir { "/root/" } else { "/root" };
                let mut harness = Harness::new([]);
                if !appeared {
                    harness.disk_mut().create(root);
                }
                harness.attach(anchor_request("w", "/root"));
                if appeared {
                    harness.disk_mut().create(root);
                    harness.inject("/", FsEvent::Changed(ClassSet::STRUCTURE));
                }
                let watch = harness.watch("w").id();
                let mut engine = harness.into_engine();

                let (opened, _) = hold(&mut engine, watch, answer.clone());

                assert_eq!(opened.as_ref(), origin, "appeared: {appeared}, over {answer:?}");
                assert_eq!(engine.watches.get(watch).and_then(|w| w.state.view()), Some(answer));
            }
        }
    }

    mod graft {
        use super::*;
        use specter_core::testkit::covered;
        use specter_core::{DirMetadata, DirSnapshot};
        use std::collections::BTreeMap;
        use std::sync::Arc;
        use std::time::{Duration, UNIX_EPOCH};

        /// Another directory under a name is a delete and a create of it: the deleted's watch is
        /// let go and the created's asked for, at a slot of its own.
        #[test]
        fn an_inode_change_releases_then_claims() {
            let (mut engine, watch) = holding(ClassSet::STRUCTURE);
            hold(&mut engine, watch, listing(100, &[("foo", covered_at(1, &[]))]));
            let foo = slot(&engine, watch, "foo").expect("the held Dir's slot");

            let answer = listing(100, &[("foo", covered_at(2, &[]))]);
            let (_, step) = commit(&mut engine, watch, "", &answer);

            let created = slot(&engine, watch, "foo").expect("a slot for the created Dir");
            assert_eq!(
                asks(&engine.tree, &step),
                [(foo, None), (created, Some(ClassSet::STRUCTURE))]
            );
        }

        /// A directory the view held, moved into a created one and given a new entry, puts that entry
        /// before its directory's own, a rename's: each entry created or renamed to takes a slot
        /// and its ask, once, in the listing that holds it, and the Tree holds no other slot.
        #[test]
        fn a_move_into_a_created_directory_claims_each_entry_once() {
            let (mut engine, watch) = holding(ClassSet::CONTENT);
            let view = listing(100, &[("held", covered_at(2, &[("x", leaf(EntryKind::File, 3))]))]);
            hold(&mut engine, watch, view);

            let held = covered_at(
                2,
                &[("new", leaf(EntryKind::File, 4)), ("x", leaf(EntryKind::File, 3))],
            );
            let c = covered_at(
                5,
                &[("a", leaf(EntryKind::File, 6)), ("held", held), ("z", leaf(EntryKind::File, 7))],
            );
            let (moved, step) = commit(&mut engine, watch, "", &listing(100, &[("c", c)]));

            let diff = moved.expect("the splice reaches the root").diff;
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
            let slots: Vec<ResourceId> = entries
                .iter()
                .map(|relative| slot(&engine, watch, relative).expect("the entry's slot"))
                .collect();
            assert_eq!(
                engine.tree.len(),
                2 + slots.len(),
                "`/` and `/root`, and no other beside them"
            );
            let claim = ClaimKey::Descendant(watch);
            let claimed: BTreeMap<_, _> =
                step.asks.into_iter().filter(|(_, askers)| !askers.is_empty()).collect();
            assert_eq!(claimed, slots.into_iter().map(|slot| (slot, smallvec![claim])).collect());
        }

        /// A directory gone lets its watch go.
        #[test]
        fn a_dir_deletion_releases_its_watch() {
            let (mut engine, watch) = holding(ClassSet::STRUCTURE);
            hold(&mut engine, watch, listing(100, &[("sub", covered_at(2, &[]))]));
            let sub = slot(&engine, watch, "sub").expect("the held Dir's slot");

            let (_, step) = commit(&mut engine, watch, "", &listing(100, &[]));

            assert_eq!(asks(&engine.tree, &step), [(sub, None)], "the deleted Dir's watch let go");
        }

        /// So does a file, under a mask that hears files.
        #[test]
        fn a_file_deletion_releases_its_watch() {
            let (mut engine, watch) = holding(ClassSet::CONTENT);
            hold(&mut engine, watch, listing(100, &[("a.rs", leaf(EntryKind::File, 1))]));
            let file = slot(&engine, watch, "a.rs").expect("the held Leaf's slot");

            let (_, step) = commit(&mut engine, watch, "", &listing(100, &[]));

            assert_eq!(asks(&engine.tree, &step), [(file, None)]);
        }

        /// A bind can place a shared slot's watch anew on a directory between this watch's claim
        /// and its release: at the rim of its scan a directory is a boundary, which takes no kernel
        /// watch. The release gives the file's claim back all the same, or it, the slot and its
        /// kernel watch would stay for the daemon's lifetime.
        #[test]
        fn a_release_gives_back_the_held_watch_whatever_the_slot_became() {
            let (mut engine, watch) = holding(ClassSet::CONTENT);
            hold(&mut engine, watch, listing(100, &[("current", leaf(EntryKind::File, 1))]));
            let file = slot(&engine, watch, "current").expect("the held Leaf's slot");
            // Placed anew: another claim's bind found a directory under the name.
            engine.tree.bind(file, ResourceKind::Dir);

            let (_, step) =
                commit(&mut engine, watch, "", &listing(100, &[("current", uncovered(2))]));

            assert_eq!(asks(&engine.tree, &step), [(file, None)]);
        }

        /// An answer whose entries the view holds is installed for its stamps — here a listing below
        /// the root whose stamp moved with no net change — and asks for no watch.
        #[test]
        fn installs_the_stamps_of_an_answer_whose_entries_the_view_holds() {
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
            let (held, answer) = (view(0), view(1));
            assert_eq!(held.dir_hash(), answer.dir_hash(), "premise: the entries are the same");
            let (mut engine, watch) = holding(ClassSet::STRUCTURE);
            hold(&mut engine, watch, TreeSnapshot::Dir(held));

            let taken = TreeSnapshot::Dir(Arc::clone(&answer));
            let (_, step) = commit(&mut engine, watch, "", &taken);

            assert!(step.asks.is_empty(), "{:?}", step.asks);
            let held = engine.watches.get(watch).and_then(|w| w.state.held());
            let view = held.and_then(HeldAnchor::view_dir).expect("the view");
            assert!(Arc::ptr_eq(view, &answer), "the answer is the view, its stamps with it");
        }

        /// A watch that hears files watches its regular file; then the file is replaced by a FIFO,
        /// beside a symlink and a new regular file. The replaced file gives its watch back, the new
        /// file takes one, and the FIFO and the symlink take none.
        #[test]
        fn watches_no_symlink_or_special_leaf() {
            let (mut engine, watch) = holding(ClassSet::CONTENT);
            hold(&mut engine, watch, listing(100, &[("f", leaf(EntryKind::File, 1))]));
            let file = slot(&engine, watch, "f").expect("the regular file's slot");

            let answer = listing(
                100,
                &[
                    ("f", leaf(EntryKind::Special, 2)),
                    ("l", leaf(EntryKind::Symlink, 3)),
                    ("r", leaf(EntryKind::File, 4)),
                ],
            );
            let (_, step) = commit(&mut engine, watch, "", &answer);

            let r = slot(&engine, watch, "r").expect("a slot");
            assert_eq!(
                asks(&engine.tree, &step),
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
            let unlisted = |inode, device| {
                ChildEntry::Dir(DirChild::Uncovered(FsIdentity::synthetic(inode, device)))
            };
            // `/root`'s listing of `held`, a directory on another device, which lists `entries`.
            let held = |entries: &[(&str, ChildEntry)]| {
                let entries = entries.iter().map(|(name, entry)| ((*name).into(), entry.clone()));
                let stamp = DirMetadata::synthetic(UNIX_EPOCH, FsIdentity::synthetic(2, 1));
                let listed = covered(Arc::new(DirSnapshot::new(stamp, entries.collect())));
                listing(100, &[("held", listed)])
            };
            let (mut engine, watch) = holding(ClassSet::STRUCTURE);
            hold(&mut engine, watch, held(&[]));

            let answer = held(&[("mount", unlisted(3, 2)), ("rim", unlisted(4, 1))]);
            let (_, step) = commit(&mut engine, watch, "", &answer);

            let mount = slot(&engine, watch, "held/mount").expect("the mount point's slot");
            assert_eq!(
                asks(&engine.tree, &step),
                [(mount, Some(ClassSet::EMPTY))],
                "its watch alone"
            );
        }

        /// A commit asks again for each slot at or under its root — the root's own included — whose
        /// object departed while its view kept the entry, at an equal hash too, by its claim and at
        /// the mask that claim holds; not for one under another root, one refused, or one only
        /// another watch's view claims. One it shares with another watch is left to that one, once
        /// an answer lists the entry no more.
        #[test]
        fn asks_again_for_the_departed_slots_its_view_still_shows() {
            let entries = [
                ("below", covered_at(3, &[])),
                ("refused", covered_at(4, &[])),
                ("theirs", leaf(EntryKind::File, 5)),
            ];
            let other = covered_at(6, &[("elsewhere", covered_at(7, &[]))]);
            let view = listing(1, &[("sub", covered_at(2, &entries)), ("other", other)]);
            let (mut engine, watch) = holding(ClassSet::STRUCTURE);
            hold(&mut engine, watch, view);
            let [sub, below, refused, elsewhere] =
                ["sub", "sub/below", "sub/refused", "other/elsewhere"]
                    .map(|relative| slot(&engine, watch, relative).expect("a slot the view holds"));
            let theirs = engine.tree.ensure_child(sub, "theirs").expect("a live sub");
            let another = ClaimKey::Descendant(WatchId::default());
            let _ = engine.tree.claim(theirs, another, ClassSet::CONTENT);
            for departed in [sub, below, theirs, elsewhere] {
                engine.tree.depart(departed);
            }
            let _ = engine.tree.refuse(refused, PRESSURE);

            let (_, step) = commit(&mut engine, watch, "sub", &listing(2, &entries));

            let claim = ClaimKey::Descendant(watch);
            assert_eq!(
                step.asks,
                BTreeMap::from([(sub, smallvec![claim]), (below, smallvec![claim])])
            );
            let structure = Some(ClassSet::STRUCTURE);
            assert_eq!(asks(&engine.tree, &step), [(sub, structure), (below, structure)]);

            let _ = engine.tree.claim(below, another, ClassSet::STRUCTURE);
            let (_, step) = commit(&mut engine, watch, "sub", &listing(2, &entries[1..]));
            assert_eq!(asks(&engine.tree, &step), [(sub, structure)], "`below` is the other's");
        }

        /// An answer the view holds no place for moves nothing: one read below a directory the view
        /// holds no listing of, though the Tree holds a slot there; and, over no view, one read at
        /// the anchor or below it.
        #[test]
        fn refuses_an_answer_its_view_holds_no_place_for() {
            let (mut engine, watch) = holding(ClassSet::STRUCTURE);
            let root = slot(&engine, watch, "").expect("the anchor's slot");
            let a = engine.tree.ensure_child(root, "a").expect("a live /root");
            let _ = engine.tree.ensure_child(a, "b").expect("a live a");
            let refused = |engine: &mut Engine, relative: &str| {
                let view = engine.watches.get(watch).and_then(|w| w.state.view()).cloned();

                let (moved, step) = commit(engine, watch, relative, &listing(200, &[]));

                assert!(moved.is_none(), "{moved:?}");
                assert!(step.asks.is_empty(), "{:?}", step.asks);
                assert_eq!(
                    engine.watches.get(watch).and_then(|w| w.state.view()),
                    view.as_ref(),
                    "the view as it was"
                );
            };

            refused(&mut engine, "");
            refused(&mut engine, "a/b");
            hold(&mut engine, watch, listing(100, &[("a", uncovered(2))]));
            refused(&mut engine, "a/b");
        }

        /// A file made a directory under one inode number diffs as a delete and a create
        /// (`diff_same_name`), so the commit reaps the file's slot and claims a new one for the
        /// directory, and for what it lists: its identity alone would read the entry as unchanged.
        #[test]
        fn a_kind_flip_under_one_inode_claims_a_new_slot() {
            let (as_file, as_dir) = (
                leaf(EntryKind::File, 42),
                covered_at(42, &[("nested.rs", leaf(EntryKind::File, 99))]),
            );
            assert_eq!(as_file.fs_id(), as_dir.fs_id(), "premise: one identity for the two");
            let (mut engine, watch) = holding(ClassSet::CONTENT);
            hold(&mut engine, watch, listing(100, &[("foo", as_file)]));
            let file = slot(&engine, watch, "foo").expect("the held Leaf's slot");

            let (_, step) = commit(&mut engine, watch, "", &listing(200, &[("foo", as_dir)]));

            assert!(engine.tree.get(file).is_none(), "the file's slot is reaped");
            let [dir, nested] = ["foo", "foo/nested.rs"]
                .map(|relative| slot(&engine, watch, relative).expect("the entry's slot"));
            let content = Some(ClassSet::CONTENT);
            assert_eq!(
                asks(&engine.tree, &step),
                [(file, None), (dir, content), (nested, content)],
                "the file's watch let go, the directory's and its file's asked for"
            );
        }
    }

    mod release_view {
        use super::*;

        /// A view let go gives back its watch's claim at each slot it holds, `d/e` below `d`, and
        /// reaps both; it passes `d/f`, a file that holds no slot, and leaves `g` the slot another
        /// watch's claim holds.
        #[test]
        fn gives_back_its_claims_at_every_depth_and_leaves_another_watchs_slot() {
            let (mut engine, watch) = holding(ClassSet::STRUCTURE);
            let d = covered_at(2, &[("e", covered_at(3, &[])), ("f", leaf(EntryKind::File, 4))]);
            hold(&mut engine, watch, listing(100, &[("d", d), ("g", leaf(EntryKind::File, 5))]));
            let [root, d, e] = ["", "d", "d/e"]
                .map(|relative| slot(&engine, watch, relative).expect("a directory's slot"));
            let g = engine.tree.ensure_child(root, "g").expect("a live /root");
            let another = ClaimKey::Descendant(WatchId::default());
            let _ = engine.tree.claim(g, another, ClassSet::CONTENT);

            let step = release(&mut engine, watch);

            assert_eq!(
                asks(&engine.tree, &step),
                [(d, None), (e, None)],
                "the view's two watches let go"
            );
            assert_eq!(slot(&engine, watch, "g"), Some(g), "another watch's slot stands");
            assert_eq!(engine.tree.len(), 3, "`/`, `/root` and `g`, and no other beside them");
        }
    }
}
