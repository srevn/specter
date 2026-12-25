//! A watch's view and the claims of its entries, moved together: a walk's first answer held whole,
//! a later one grafted onto the view, and the view let go.

use crate::tree::ClaimKey;
use crate::watch::state::{HeldAnchor, PathSet, TreeSnapshot, diff_tree};
use crate::watch::turn::Turn;
use smallvec::SmallVec;
use specter_core::{
    ChildEntry, ClassSet, Diff, DirChild, DirSnapshot, EntryPath, ResourceId, ResourceKind,
};

/// What a commit moved in its watch's view, at its walk's root: what the view held there, and what
/// the answer shows over it.
#[derive(Debug)]
pub(super) struct Commit {
    pub(super) prior: TreeSnapshot,
    pub(super) diff: Diff,
}

impl HeldAnchor {
    /// `answer`, a walk's at the anchor, is the view of a watch that holds none: each entry it lists
    /// that takes a kernel watch is claimed ([`claim_listed`]), and it is held whole. With no view
    /// the watch holds no claim under its anchor, so none is let go and none asks again.
    pub(super) fn hold_view(&mut self, answer: TreeSnapshot, turn: &mut Turn<'_>) {
        if let TreeSnapshot::Dir(listing) = &answer {
            claim_listed(listing, turn.seat().anchor, turn);
        }
        self.install_view(answer);
    }

    /// `answer`, a walk's at `root` that read all it was sent for, is grafted onto the view: spliced
    /// in, whatever its hash ([`TreeSnapshot::splice`]), the claims under the root's slot brought
    /// to it. The entries it dropped let theirs go ([`release_deleted`]), those it added claim theirs
    /// as it lists them ([`claim_created`]), and those it still shows that the Tree holds departed
    /// ask again, but at or under `unread`, the directories the walk could not read
    /// ([`claim_departed`]). A file anchor's view lists no entry, and has no claim to bring.
    ///
    /// Hands back what it moved; `None` where the watch holds no view, the view no place for the
    /// answer, or the Tree no slot, which changes nothing and says nothing: its caller's breach. A
    /// walk over no view is rooted at its anchor, whose answer is held whole ([`Self::hold_view`]),
    /// and nothing reaps a directory on the way to a walk's root while the walk runs, the watch's
    /// own claim holding each.
    #[must_use]
    pub(super) fn graft(
        &mut self, root: &EntryPath, answer: &TreeSnapshot, unread: &PathSet, turn: &mut Turn<'_>,
    ) -> Option<Commit> {
        // Before any release or claim, so an answer the view holds no place for leaves the Tree as
        // it is. The root's slot is found, never made: the root is the anchor, or a directory the
        // view lists as read, whose slot its watch's claim holds.
        let (view, prior) = self.view()?.splice(root, answer)?;
        let base = turn.tree().find_descendant(turn.seat().anchor, root)?;
        // At the root's slot, the base of every release and claim, so no entry walks the path to it
        // again.
        let diff = diff_tree(&prior, answer);
        if let TreeSnapshot::Dir(listing) = answer {
            // Releases before claims: a name whose kind changed is a delete and a create of one
            // segment, and the release reaps the old slot, so the claim takes a fresh one; claimed
            // first, the release would then let the new watch go. The departed slots come last, once
            // they are the entries the view still shows.
            release_deleted(&diff, base, turn);
            claim_created(&diff, base, listing, turn);
            claim_departed(base, unread, turn);
        }
        self.install_view(view);
        Some(Commit { prior, diff })
    }

    /// The watch lets go of every claim it holds under its anchor, as what it holds of it goes, with
    /// the object there or with the watch: the entries of its view are those claims' membership
    /// ([`release_listed`]). There are none where no read has read that object, or where it is a
    /// file.
    pub(super) fn release_view(&self, turn: &mut Turn<'_>) {
        if let Some(listing) = self.view_dir() {
            release_listed(listing, turn.seat().anchor, turn);
        }
    }
}

/// The classes the kernel watch on `entry`, which `listing` holds, is asked with by a watch whose
/// mask is `events`, where the entry holds one: the mask for a directory the walk listed, and for a
/// regular file where the mask hears files. A mount point — a directory the walk did not list, on
/// another device than `listing` — is watched for its departure alone, under a mask that hears one
/// (`structure`): on Linux its own watch is the one an unmount raises a note on. Nothing else holds
/// a watch: a symlink or a special file ([`ResourceKind::try_from`]), a directory the walk could
/// not read, or a boundary on its listing's device, whose coming and going its listing's watch
/// reports.
fn watched_as(events: ClassSet, listing: &DirSnapshot, entry: &ChildEntry) -> Option<ClassSet> {
    match entry {
        ChildEntry::Leaf(leaf) => {
            let regular = matches!(ResourceKind::try_from(leaf.kind()), Ok(ResourceKind::File));
            // A file's own watch says its content and its metadata; its coming and going is its
            // directory's.
            (regular && events.intersects(ClassSet::CONTENT | ClassSet::METADATA)).then_some(events)
        }
        ChildEntry::Dir(DirChild::Covered(_)) => Some(events),
        ChildEntry::Dir(DirChild::Uncovered(fs_id)) => {
            let mount = fs_id.device() != listing.root_metadata().fs_id().device();
            (mount && events.contains(ClassSet::STRUCTURE)).then_some(ClassSet::EMPTY)
        }
        ChildEntry::Dir(DirChild::Denied(_)) => None,
    }
}

/// Claim the kernel watch of each entry `listing` holds that takes one ([`watched_as`]), at its slot
/// under `dir`, the listing's own, made where the Tree holds none: an entry that holds no watch takes
/// no slot. Inverse of [`release_listed`].
fn claim_listed(listing: &DirSnapshot, dir: ResourceId, turn: &mut Turn<'_>) {
    for (name, entry) in listing.entries() {
        let Some(mask) = watched_as(turn.seat().events, listing, entry) else {
            continue;
        };
        let resource = turn.ensure_child(dir, name);
        turn.claim(resource, ClaimKey::Descendant, mask);
        if let ChildEntry::Dir(DirChild::Covered(below)) = entry {
            claim_listed(below, resource, turn);
        }
    }
}

/// Give back the [`ClaimKey::Descendant`] claim the watch holds at each entry `listing` holds, at
/// its slot under `dir`, the listing's own, and reap each slot nothing holds any more. Like
/// [`release_deleted`], it reads the slot's claims, never [`watched_as`].
fn release_listed(listing: &DirSnapshot, dir: ResourceId, turn: &mut Turn<'_>) {
    for (name, entry) in listing.entries() {
        let Some(resource) = turn.tree().find(dir, name) else {
            continue;
        };
        turn.release(resource, ClaimKey::Descendant);
        // A slot that went had no child, so nothing below it holds a claim. Under one that stands,
        // the last reap below it may take it and `dir` with it, their claims given back first: the
        // entries after this one then find no slot, and hold none.
        if !turn.try_reap(resource)
            && let ChildEntry::Dir(DirChild::Covered(below)) = entry
        {
            release_listed(below, resource, turn);
        }
    }
}

/// Give back the [`ClaimKey::Descendant`] claim the watch holds at each entry `diff` deleted or
/// renamed away, relative paths under `base`, and reap each slot nothing holds any more.
///
/// A release reads the slot's claims, never [`watched_as`]: what the watch holds there is given back,
/// so no change in what an install would decide — what the name holds since, or a rule that moved —
/// can strand a kernel watch. An entry the watch asked no watch for has nothing to give back: a slot
/// the Tree holds at its name is another holder's, which the reap leaves.
fn release_deleted(diff: &Diff, base: ResourceId, turn: &mut Turn<'_>) {
    // Reversed, the chain yields every `renamed.from` and then every `deleted`, each list staged
    // depth-first with a directory before its entries, so a child goes before its parent. That spares
    // the reap its cascade, nothing more: the cascade reaps a parent its last child let go in any
    // order.
    let deleted = diff.deleted.iter().chain(diff.renamed.iter().map(|r| &r.from));
    for entry in deleted.rev() {
        if let Some(resource) = turn.tree().find_descendant(base, &entry.relative) {
            turn.release(resource, ClaimKey::Descendant);
            turn.try_reap(resource);
        }
    }
}

/// Claim the kernel watch of each entry `diff` created or renamed to that holds one, as `answer`
/// lists it ([`watched_as`]), at its slot under `base`, made where the Tree holds none: an entry
/// that holds no watch takes no slot. `answer` is the walk's answer at `base`, its root's slot, which
/// the graft found live: every slot made lies below it. Each listing on an entry's way is asked
/// before its slot is made, so an entry `answer` does not list makes none; a diff made over `answer`
/// lists no such entry.
fn claim_created(diff: &Diff, base: ResourceId, answer: &DirSnapshot, turn: &mut Turn<'_>) {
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
                    dir = turn.ensure_child(dir, segment);
                    listing = below;
                }
                frames.push((parent, dir, listing));
                (dir, listing)
            }
        };
        let Some(read) = listing.entries().get(name) else {
            continue;
        };
        let Some(mask) = watched_as(turn.seat().events, listing, read) else {
            continue;
        };
        let resource = turn.ensure_child(dir, name);
        turn.claim(resource, ClaimKey::Descendant, mask);
        if let ChildEntry::Dir(DirChild::Covered(below)) = read {
            frames.push((entry.relative.as_str(), resource, below));
        }
    }
}

/// Ask again for the watch of each slot at or under `base` the Tree holds departed — its object left
/// its name, or an overflow lost word of it — while the watch's view kept the entry: a commit that
/// still shows it claims it again, at the mask it holds there, and the slot's mark is what asks
/// ([`crate::tree::Tree::claim`]). Identity cannot tell two objects under one name apart where the
/// file system hands a freed inode number back, so an entry made again diffs as modified, or not at
/// all, and no claim of it leaves or arrives. The anchor is no entry of the view: a hold in doubt
/// asks for its watch ([`crate::Engine::descend`]).
///
/// A directory of `unread` the commit shows as it was last read, so of what lies at or under it it
/// shows nothing: that is left departed for the answer that reads it. Asked for now it would be
/// refused, and a refused slot is asked for by no commit after.
fn claim_departed(base: ResourceId, unread: &PathSet, turn: &mut Turn<'_>) {
    let key = ClaimKey::Descendant(turn.id());
    let tree = turn.tree();
    let departed: SmallVec<[(ResourceId, ClassSet); 4]> = tree
        .departed()
        .filter(|&resource| resource == base || tree.ancestors(resource).any(|above| above == base))
        .filter_map(|resource| {
            let slot = tree.get(resource)?;
            let mask = *slot.claims().get(&key)?;
            (!unread.any_at_or_above(slot.path())).then_some((resource, mask))
        })
        .collect();
    for (resource, mask) in departed {
        turn.claim(resource, ClaimKey::Descendant, mask);
    }
}

#[cfg(test)]
mod tests {
    use super::Commit;
    use crate::Engine;
    use crate::step::Step;
    use crate::testkit::{Harness, PRESSURE, anchor_request, asks};
    use crate::tree::ClaimKey;
    use crate::watch::state::{HeldAnchor, PathSet, TreeSnapshot};
    use smallvec::smallvec;
    use specter_core::testkit::{covered_at, dir_snapshot_nested_at, entry_path, leaf, uncovered};
    use specter_core::{
        ChildEntry, ClassSet, DirChild, EntryKind, FsIdentity, ResourceId, ResourceKind, WatchId,
        WatchRequest,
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

    /// `watch` holds `answer`, a first read's, as its view ([`HeldAnchor::hold_view`]): the step.
    fn hold(engine: &mut Engine, watch: WatchId, answer: TreeSnapshot) -> Step {
        let mut step = Step::new(Instant::now());
        engine.lend(watch, &mut step, |state, turn| {
            state.held_mut().expect("it holds its anchor").hold_view(answer, turn);
        });
        step
    }

    /// `answer`, a later read's at `root`, a path under the anchor, is committed to `watch`'s view
    /// ([`HeldAnchor::graft`]): what it moved, and the step.
    fn commit(
        engine: &mut Engine, watch: WatchId, root: &str, answer: &TreeSnapshot,
    ) -> (Option<Commit>, Step) {
        let mut step = Step::new(Instant::now());
        let commit = engine
            .lend(watch, &mut step, |state, turn| {
                let held = state.held_mut().expect("it holds its anchor");
                held.graft(&entry_path(root), answer, &PathSet::default(), turn)
            })
            .expect("attached");
        (commit, step)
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
        use specter_core::testkit::denied;

        /// A first read claims each entry that holds a watch, in the listing that holds it, at a
        /// slot of its own made in the listing's order, and takes a slot for no other: none of
        /// `locked`, a directory the walk could not read, the FIFO `p` and the symlink `z` holds a
        /// watch.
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
                    ("p", leaf(EntryKind::Special, 8)),
                    ("z", leaf(EntryKind::Symlink, 9)),
                ],
            );

            let step = hold(&mut engine, watch, answer);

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

                let step = hold(&mut engine, watch, answer.clone());

                let slot = |name| slot(&engine, watch, name).expect("a slot the answer lists");
                let mut asked = vec![(slot("listed"), Some(events))];
                asked.extend(mount.map(|mask| (slot("mount"), Some(mask))));
                assert_eq!(asks(&engine.tree, &step), asked, "{events:?}");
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
    }
}
