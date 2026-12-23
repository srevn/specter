//! What every step leaves true of the engine, asserted after each step a testkit driver takes.

use crate::Engine;
use crate::coverage::is_held;
use crate::model::{ClaimKey, Resource};
use specter_core::{ChildEntry, DirChild, ResourceId, ScanPath, listing_at};
use std::collections::BTreeSet;
use std::iter;

/// Panics, naming the breach, as a step left `engine` with:
/// - a claim on a slot's watch that is not where its watch says:
///   - any claim, under a number the registry lacks: it outlives its watch;
///   - an anchor's, on a slot other than its watch's anchor, or on one its watch does not hold;
///   - the one above an anchor, on a directory other than its watch's prefix;
///   - a descendant's, on an entry its watch's view does not list;
/// - a directory below an anchor that its watch's view lists as read, on no slot that holds the
///   watch's descendant claim: a walk roots at such a directory, and is committed at its slot;
/// - a watch whose anchor's slot spells its path otherwise: the watch keeps the path it was founded
///   on, and the Tree joins the slot's from its segments;
/// - a watch that holds its anchor and claims no watch there, or, but past its fire, one the kernel
///   put on no object (`Tree::is_bound`): no kernel watch speaks for the tree it goes on reading;
/// - a draining watch whose burst runs nothing (`Watch::holds_ancestors`): what drains has a run
///   held back, and an `absorb` rests the watch whose burst it takes in;
/// - a draining watch that nothing holds (`is_held`): a step in which a hold drops rests what drained
///   for it as it ends;
/// - a registry whose watches filed as draining (`Watches::draining`) are not those whose burst
///   drains, or whose bursts filed as due (`Watches::due`) are not each at the instant its watch's
///   state says (`WatchState::due`): the edges that write a burst file its watch by it, and a watch
///   or a burst assigned whole through `Watches::get_mut` files nothing;
/// - a slot below `/` that nothing holds (`Resource::is_held`): no claim, no watch anchored there
///   or run kept past one, and no slot below it that one of them holds; a refusal that stands on it
///   holds nothing. No reader lists such a slot, so the slots held are counted against the Tree's,
///   and the breach names none.
///
/// It holds after [`Engine::step`], whose round answers every ask; not after `Engine::dispatch`
/// alone, where an anchor's claim and the one above an anchor may await their answers.
pub fn assert_invariants(engine: &Engine) {
    let Engine { tree, watches, .. } = engine;
    for id in tree.bound().chain(tree.unbound()) {
        let resource = tree.get(id).expect("a marked slot is live");
        for &key in resource.claims().keys() {
            let (ClaimKey::Anchor(watch) | ClaimKey::Prefix(watch) | ClaimKey::Descendant(watch)) =
                key;
            let path = resource.path().display();
            let Some(holder) = watches.get(watch) else {
                panic!("a claim outlives its watch: {key:?} on {path}");
            };
            assert!(
                match key {
                    ClaimKey::Anchor(_) => {
                        holder.state().holds_anchor() && holder.anchor() == id
                    }
                    ClaimKey::Prefix(_) => holder.prefix() == Some(id),
                    ClaimKey::Descendant(_) => holder
                        .view_dir()
                        .zip(tree.names_between(holder.anchor(), id))
                        .and_then(|(view, names)| {
                            let (name, above) = names.split_last()?;
                            listing_at(view, above.iter().copied())?.entries().get(*name)
                        })
                        .is_some(),
                },
                "a claim is not where its watch says: {key:?} on {path}",
            );
        }
    }
    for (id, watch) in watches.iter() {
        // The view and the Tree descended together from the anchor, each read directory by its slot
        // under its parent's.
        let key = ClaimKey::Descendant(id);
        let mut dirs: Vec<_> =
            watch.view_dir().map(|view| (watch.anchor(), view)).into_iter().collect();
        while let Some((dir, listing)) = dirs.pop() {
            for (name, entry) in listing.entries() {
                let ChildEntry::Dir(DirChild::Covered(below)) = entry else {
                    continue;
                };
                let Some(child) = tree.find(dir, name).filter(|&child| {
                    tree.get(child).is_some_and(|resource| resource.claims().contains_key(&key))
                }) else {
                    let resource = tree.get(dir).expect("a slot the descent reached is live");
                    panic!(
                        "a directory a view lists as read lacks its claim: {key:?} on {}",
                        resource.path().join(name.as_str()).display(),
                    );
                };
                dirs.push((child, below));
            }
        }
    }
    for (id, watch) in watches.iter() {
        let anchor = tree.get(watch.anchor());
        assert!(
            anchor.is_some_and(|anchor| anchor.path().as_os_str() == watch.path().as_os_str()),
            "a watch's path is not its anchor's: {id:?} on {}",
            watch.path().display(),
        );
        assert!(
            !watch.state().holds_anchor()
                || anchor.is_some_and(|a| a.claims().contains_key(&ClaimKey::Anchor(id))),
            "a watch holds its anchor and claims no watch there: {id:?} on {}",
            watch.path().display(),
        );
        // A run keeps a hold whose anchor is away or refused, until its read has answered.
        assert!(
            !watch.state().holds_anchor()
                || watch.post_fire_burst().is_some()
                || tree.is_bound(watch.anchor()),
            "a watch holds its anchor, whose slot is unbound: {id:?} on {}",
            watch.path().display(),
        );
    }
    // Read off every watch's state, never the registry's set: a rule that read the set would pass a
    // writer that forgot it.
    let draining: Vec<_> =
        watches.iter().filter(|(_, watch)| watch.state().is_draining()).collect();
    let mut scratch = ScanPath::default();
    for (id, watch) in &draining {
        assert!(
            watch.holds_ancestors(),
            "a watch drains for a run it will not start: {id:?} on {}",
            watch.path().display(),
        );
        assert!(
            is_held(tree, watches, watch, &mut scratch),
            "a watch drains, held by nothing: {id:?} on {}",
            watch.path().display(),
        );
    }
    assert_eq!(
        watches.draining().map(|(id, _)| id).collect::<Vec<_>>(),
        draining.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
        "the watches filed as draining are not those that drain",
    );
    let due: BTreeSet<_> =
        watches.iter().filter_map(|(id, watch)| Some((watch.state().due()?, id))).collect();
    assert_eq!(
        watches.due(),
        &due,
        "the bursts filed as due are not each at the instant it is due"
    );
    // Each live slot a claim, a watch or a kept run holds, and each slot above one: every slot but
    // `/`, which stands held or not and is among them wherever any is. A number whose slot is gone
    // counts none, or it would hide a slot nothing holds.
    let held: BTreeSet<ResourceId> = tree
        .bound()
        .chain(tree.unbound())
        .filter(|&id| tree.get(id).is_some_and(Resource::is_claimed))
        .chain(watches.iter().map(|(_, watch)| watch.anchor()))
        .chain(watches.orphan_runs().map(|run| run.anchor))
        .filter(|&id| tree.get(id).is_some())
        .flat_map(|id| iter::once(id).chain(tree.ancestors(id)))
        .collect();
    assert!(
        tree.len() <= held.len().max(1),
        "a slot stands, held by nothing: {} of the Tree's {} slots are held",
        held.len(),
        tree.len(),
    );
}

#[cfg(test)]
mod tests {
    //! Each rule trips on a breach forged on the model, as no step leaves one.

    use super::assert_invariants;
    use crate::model::{ClaimKey, EntryNote, NoteOrigin, Reach, TreeSnapshot, Watch};
    use crate::testkit::{NO_EVENTS, PRESSURE, SETTLE, anchor_request};
    use crate::{Engine, StepOutput};
    use specter_core::testkit::{covered, dir_snapshot, dir_snapshot_nested};
    use specter_core::{AbsorbMode, ClassSet, EntryKind, ResourceId, ResourceKind, WatchId};
    use std::path::Path;
    use std::sync::Arc;
    use std::time::Instant;

    /// An engine whose one watch, `w`, anchored at `/d/w`, holds no anchor and no claim: the engine,
    /// the watch, and the slots of `/d` and `/d/w`.
    fn watch_at_d_w() -> (Engine, WatchId, ResourceId, ResourceId) {
        let mut engine = Engine::new();
        let root = engine.tree.ensure_root();
        let d = engine.tree.ensure_child(root, "d").expect("a live /");
        let w = engine.tree.ensure_child(d, "w").expect("a live /d");
        let id = engine
            .watches
            .insert(&mut engine.tree, Watch::requested(w, &anchor_request("w", "/d/w")));
        (engine, id, d, w)
    }

    /// The engine [`watch_at_d_w`] gives, its watch holding its anchor over a view of nothing: a
    /// note starts its burst, which rests for its first read.
    fn resting_at_d_w() -> (Engine, WatchId) {
        let (mut engine, watch, _, _) = watch_at_d_w();
        let live = engine.watches.get_mut(watch).expect("an attached watch");
        let _ = live.hold_anchor(ResourceKind::Dir);
        live.install_view(TreeSnapshot::Dir(dir_snapshot(&[])));
        let note = EntryNote::Listing(Arc::from(Path::new("/d/w")));
        let mut out = StepOutput::default();
        engine.note(watch, &note, NoteOrigin::Event, Instant::now(), &mut out);
        (engine, watch)
    }

    /// The engine [`resting_at_d_w`] gives, its watch draining though nothing in its tree holds it:
    /// the engine's own transitions take its burst through a closing read, answered, to a conclusion
    /// held back.
    fn draining_at_d_w() -> (Engine, WatchId) {
        let (mut engine, watch) = resting_at_d_w();
        let mut out = StepOutput::default();
        engine.transition_to_verifying(watch, Reach::Close, Instant::now(), &mut out);
        engine.transition_to_draining(watch, &mut out);
        assert!(
            engine.watches.get(watch).is_some_and(|w| w.state().is_draining()),
            "fixture: the watch drains"
        );
        (engine, watch)
    }

    /// A watch gone from the registry, its claim on the directory it stood on left behind.
    #[test]
    #[should_panic(expected = "a claim outlives its watch: Prefix(")]
    fn a_claim_that_outlives_its_watch() {
        let (mut engine, watch, d, _) = watch_at_d_w();
        let _ = engine.tree.claim(d, ClaimKey::Prefix(watch), ClassSet::STRUCTURE);
        engine.watches.remove(&mut engine.tree, watch);
        assert_invariants(&engine);
    }

    /// A watch that holds no anchor, its anchor's claim awaiting an answer past the round.
    #[test]
    #[should_panic(expected = "a claim is not where its watch says: Anchor(")]
    fn an_anchors_claim_whose_watch_holds_no_anchor() {
        let (mut engine, watch, _, w) = watch_at_d_w();
        let _ = engine.tree.claim(w, ClaimKey::Anchor(watch), NO_EVENTS);
        assert_invariants(&engine);
    }

    /// A watch that holds its anchor, `/d/w`, its anchor's claim on `/d`.
    #[test]
    #[should_panic(expected = "a claim is not where its watch says: Anchor(")]
    fn an_anchors_claim_off_its_watchs_anchor() {
        let (mut engine, watch, d, _) = watch_at_d_w();
        let live = engine.watches.get_mut(watch).expect("an attached watch");
        let _ = live.hold_anchor(ResourceKind::Dir);
        let _ = engine.tree.claim(d, ClaimKey::Anchor(watch), NO_EVENTS);
        assert_invariants(&engine);
    }

    /// A watch that stands on `/d`, its claim on `/`, which it left, kept.
    #[test]
    #[should_panic(expected = "a claim is not where its watch says: Prefix(")]
    fn a_claim_above_an_anchor_off_its_prefix() {
        let (mut engine, watch, d, _) = watch_at_d_w();
        let root = engine.tree.ensure_root();
        let _ = engine.tree.claim(root, ClaimKey::Prefix(watch), ClassSet::STRUCTURE);
        let _ = engine.watches.get_mut(watch).expect("an attached watch").replace_prefix(d);
        assert_invariants(&engine);
    }

    /// A watch whose view lists `a` alone, with a claim on `b`.
    #[test]
    #[should_panic(expected = "a claim is not where its watch says: Descendant(")]
    fn a_descendants_claim_on_an_entry_its_view_does_not_list() {
        let (mut engine, watch, _, w) = watch_at_d_w();
        let live = engine.watches.get_mut(watch).expect("an attached watch");
        let _ = live.hold_anchor(ResourceKind::Dir);
        live.install_view(TreeSnapshot::Dir(dir_snapshot(&[("a", EntryKind::File, 1)])));
        let b = engine.tree.ensure_child(w, "b").expect("a live /d/w");
        let _ = engine.tree.claim(b, ClaimKey::Descendant(watch), NO_EVENTS);
        assert_invariants(&engine);
    }

    /// A watch that holds its anchor, `/d/w`, over a view that lists `a` as read, whose slot holds
    /// no claim.
    #[test]
    #[should_panic(expected = "a directory a view lists as read lacks its claim: ")]
    fn a_directory_its_view_lists_as_read_with_no_claim() {
        let (mut engine, watch, _, w) = watch_at_d_w();
        let live = engine.watches.get_mut(watch).expect("an attached watch");
        let _ = live.hold_anchor(ResourceKind::Dir);
        let view = dir_snapshot_nested(&[("a", covered(dir_snapshot(&[])))]);
        live.install_view(TreeSnapshot::Dir(view));
        let _ = engine.tree.ensure_child(w, "a").expect("a live /d/w");
        assert_invariants(&engine);
    }

    /// A watch founded at the slot of `/d` from a request for `/d/w`.
    #[test]
    #[should_panic(expected = "a watch's path is not its anchor's: ")]
    fn a_watch_whose_path_is_not_its_anchors() {
        let (mut engine, _, d, _) = watch_at_d_w();
        let _ = engine
            .watches
            .insert(&mut engine.tree, Watch::requested(d, &anchor_request("v", "/d/w")));
        assert_invariants(&engine);
    }

    /// A watch that holds its anchor, `/d/w`, whose slot no claim holds.
    #[test]
    #[should_panic(expected = "a watch holds its anchor and claims no watch there: ")]
    fn a_held_anchor_its_watch_does_not_claim() {
        let (engine, _) = resting_at_d_w();
        assert_invariants(&engine);
    }

    /// A watch that holds its anchor, `/d/w`, before its fire, the slot's watch refused.
    #[test]
    #[should_panic(expected = "a watch holds its anchor, whose slot is unbound: ")]
    fn a_held_anchor_whose_slot_is_unbound() {
        let (mut engine, watch) = resting_at_d_w();
        let anchor = engine.watches.get(watch).expect("an attached watch").anchor();
        let _ = engine.tree.claim(anchor, ClaimKey::Anchor(watch), NO_EVENTS);
        let _ = engine.tree.refuse(anchor, PRESSURE);
        assert_invariants(&engine);
    }

    /// A watch that holds its anchor, `/d/w`, draining under an `absorb` window that takes its burst
    /// in, and that rested nothing.
    #[test]
    #[should_panic(expected = "a watch drains for a run it will not start: ")]
    fn a_draining_watch_whose_burst_folds() {
        let (mut engine, watch) = draining_at_d_w();
        let live = engine.watches.get_mut(watch).expect("an attached watch");
        live.arm_absorb(Instant::now() + SETTLE, AbsorbMode::ConsumeOnFirst);
        let anchor = live.anchor();
        let _ = engine.tree.claim(anchor, ClaimKey::Anchor(watch), NO_EVENTS);
        assert_invariants(&engine);
    }

    /// A watch that holds its anchor, `/d/w`, draining with nothing nested in its tree.
    #[test]
    #[should_panic(expected = "a watch drains, held by nothing: ")]
    fn a_draining_watch_held_by_nothing() {
        let (mut engine, watch) = draining_at_d_w();
        let anchor = engine.watches.get(watch).expect("an attached watch").anchor();
        let _ = engine.tree.claim(anchor, ClaimKey::Anchor(watch), NO_EVENTS);
        assert_invariants(&engine);
    }

    /// A draining watch replaced whole through the registry's borrow, by the watch its request founds
    /// at its anchor: the registry files it as draining still.
    #[test]
    #[should_panic(expected = "the watches filed as draining are not those that drain")]
    fn a_watch_filed_as_draining_that_does_not_drain() {
        let (mut engine, watch) = draining_at_d_w();
        let live = engine.watches.get_mut(watch).expect("an attached watch");
        *live = Watch::requested(live.anchor(), &anchor_request("w", "/d/w"));
        assert_invariants(&engine);
    }

    /// A resting watch replaced whole through the registry's borrow, by the watch its request founds
    /// at its anchor: the registry files its burst as due still.
    #[test]
    #[should_panic(expected = "the bursts filed as due are not each at the instant it is due")]
    fn a_watch_filed_as_due_that_is_due_at_nothing() {
        let (mut engine, watch) = resting_at_d_w();
        let live = engine.watches.get_mut(watch).expect("an attached watch");
        *live = Watch::requested(live.anchor(), &anchor_request("w", "/d/w"));
        assert_invariants(&engine);
    }

    /// A slot below `/d` that no claim, no watch and no slot below it holds.
    #[test]
    #[should_panic(expected = "a slot stands, held by nothing: 3 of the Tree's 4 slots are held")]
    fn a_slot_held_by_nothing() {
        let (mut engine, _, d, _) = watch_at_d_w();
        let _ = engine.tree.ensure_child(d, "v").expect("a live /d");
        assert_invariants(&engine);
    }

    /// A slot below `/d` whose one claim, refused, was released, and which no reap took: the refusal
    /// that stands on it holds nothing.
    #[test]
    #[should_panic(expected = "a slot stands, held by nothing: 3 of the Tree's 4 slots are held")]
    fn a_refused_slot_held_by_nothing() {
        let (mut engine, watch, d, _) = watch_at_d_w();
        let v = engine.tree.ensure_child(d, "v").expect("a live /d");
        let key = ClaimKey::Descendant(watch);
        let _ = engine.tree.claim(v, key, NO_EVENTS);
        let _ = engine.tree.refuse(v, PRESSURE);
        let _ = engine.tree.release(v, key);
        assert_invariants(&engine);
    }
}
