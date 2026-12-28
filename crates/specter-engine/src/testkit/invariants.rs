//! What every step leaves true of the engine, asserted after each step a testkit driver takes.

use crate::Engine;
use crate::tree::{ClaimKey, Resource};
use crate::watch::HeldAnchor;
use specter_core::{
    ChildEntry, ClassSet, DirChild, DirSnapshot, EntryKind, ResourceId, ScanConfig, WatchId,
    WatchTarget,
};
use std::collections::{BTreeMap, BTreeSet};
use std::iter;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

/// Panics, naming the breach, as a step left `engine` with:
/// - a claim on a slot's kernel watch that is not where its watch says:
///   - any claim, under a number the registry lacks: it outlives its watch;
///   - an anchor's, on a slot other than its watch's anchor, or on one its watch does not hold;
///   - the one above an anchor, on a directory other than its watch's prefix;
/// - a watch that stands on a directory it claims no kernel watch on: no note there would have it
///   look down its path again;
/// - a watch that holds its anchor and claims no kernel watch there, or, but past its fire, one the
///   kernel put on no object (`Tree::is_bound`): no kernel watch speaks for the tree it goes on
///   reading;
/// - a watch that reads its tree under another scan than its request's (`Watches::request`), or
///   claims its anchor for other classes, a dynamic watch's own being its pattern's chain and the
///   classes that witness a match set: its account would say what the watch does not do;
/// - a watch whose claims on entries are not those its view takes (`entry_claims`): one on an entry
///   the view does not list, an entry it lists left unclaimed, or one claimed for other classes;
/// - a draining watch whose burst runs nothing (`WatchState::holds_ancestors_as`): what drains has
///   a run held back, and an `absorb` rests the watch whose burst it takes in;
/// - a draining watch that nothing holds (`Engine::holds_back`): a step in which a hold drops rests
///   what drained for it as it ends;
/// - a registry whose watches filed as draining (`Watches::draining`) are not those whose burst
///   drains, or whose bursts filed as due (`Watches::due`) are not each at the instant its watch's
///   state says (`HeldAnchor::due`): a watch is filed by the burst it holds as its loan ends
///   (`Watches::lend`);
/// - a slot below `/` that nothing holds (`Resource::is_held`): no claim, no watch anchored there
///   or run kept past one, and no slot below it that one of them holds; a refusal that stands on it
///   holds nothing. No reader lists such a slot, so the slots held are counted against the Tree's,
///   and the breach names none;
/// - a watch whose word alone (`WatchAccount::label`) is not its state's (`WatchAccount::state`):
///   `list` and `show` would part.
///
/// It holds after [`Engine::step`], whose round answers every ask; not after `Engine::dispatch`
/// alone, where an anchor's claim and the one above an anchor may await their answers.
pub fn assert_invariants(engine: &Engine) {
    let Engine { tree, watches, .. } = engine;
    let mut claimed: BTreeMap<WatchId, BTreeMap<PathBuf, ClassSet>> = BTreeMap::new();
    for id in tree.bound().chain(tree.unbound()) {
        let resource = tree.get(id).expect("a marked slot is live");
        for (&key, &mask) in resource.claims() {
            let path = resource.path();
            let Some(holder) = watches.get(key.holder()) else {
                panic!("a claim outlives its watch: {key:?} on {}", path.display());
            };
            let claims = match key {
                ClaimKey::Anchor(_) => holder.state.holds_anchor().then_some(holder.seat.anchor),
                ClaimKey::Prefix(_) => holder.state.prefix(),
                ClaimKey::Entry(watch) => {
                    claimed.entry(watch).or_default().insert(path.to_path_buf(), mask);
                    continue;
                }
            };
            assert_eq!(
                claims,
                Some(id),
                "a claim is not where its watch says: {key:?} on {}",
                path.display(),
            );
        }
    }
    for (id, watch) in watches.iter() {
        assert!(
            watch.state.prefix().is_none_or(|dir| {
                tree.get(dir).is_some_and(|dir| dir.claims().contains_key(&ClaimKey::Prefix(id)))
            }),
            "a watch stands on a directory it claims no watch on: {id:?} on {}",
            watch.seat.path.display(),
        );
        let anchor = tree.get(watch.seat.anchor);
        let mask = anchor.and_then(|anchor| anchor.claims().get(&ClaimKey::Anchor(id)));
        assert!(
            !watch.state.holds_anchor() || mask.is_some(),
            "a watch holds its anchor and claims no watch there: {id:?} on {}",
            watch.seat.path.display(),
        );
        let request = watches.request(watch);
        let (scan_config, events) = match &request.target {
            // The dynamic watch itself, and none of its matches, each under a name of its own.
            WatchTarget::Pattern(pattern) if watch.seat.name == request.name => {
                (ScanConfig::MatchChain(Arc::clone(&pattern.chain)), ClassSet::MEMBERSHIP_CHANGES)
            }
            WatchTarget::Path(_) | WatchTarget::Pattern(_) => {
                (ScanConfig::Subtree(request.scan.clone()), request.events)
            }
        };
        assert_eq!(
            watch.seat.scan_config,
            scan_config,
            "a watch reads its tree under another scan than its request's: {id:?} on {}",
            watch.seat.path.display(),
        );
        assert!(
            mask.is_none_or(|&mask| mask == events),
            "a watch hears its anchor by other classes than its request's: {id:?} on {}",
            watch.seat.path.display(),
        );
        // A run keeps a hold whose anchor is away or refused, until its read has answered.
        assert!(
            watch
                .state
                .held()
                .is_none_or(|held| held.is_past_fire() || tree.is_bound(watch.seat.anchor)),
            "a watch holds its anchor, whose slot is unbound: {id:?} on {}",
            watch.seat.path.display(),
        );
        let view = watch.state.held().and_then(HeldAnchor::view_dir);
        assert_eq!(
            claimed.remove(&id).unwrap_or_default(),
            view.zip(mask).map_or_default(|(listing, &events)| {
                entry_claims(&watch.seat.path, listing, events)
            }),
            "the entries a watch claims are not those its view takes: {id:?} on {}",
            watch.seat.path.display(),
        );
    }
    // Read off every watch's state, never the registry's set: a rule that read the set would pass a
    // writer that forgot it.
    let draining: Vec<_> = watches
        .iter()
        .filter(|(_, watch)| watch.state.held().is_some_and(HeldAnchor::is_draining))
        .collect();
    for (id, watch) in &draining {
        assert!(
            watch.state.holds_ancestors_as().is_some(),
            "a watch drains for a run it will not start: {id:?} on {}",
            watch.seat.path.display(),
        );
        assert!(
            engine.holds_back(watch),
            "a watch drains, held by nothing: {id:?} on {}",
            watch.seat.path.display(),
        );
    }
    assert_eq!(
        watches.draining().map(|(id, _)| id).collect::<Vec<_>>(),
        draining.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
        "the watches filed as draining are not those that drain",
    );
    let due: BTreeSet<_> =
        watches.iter().filter_map(|(id, watch)| Some((watch.state.held()?.due()?, id))).collect();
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
        .chain(watches.iter().map(|(_, watch)| watch.seat.anchor))
        .chain(watches.orphan_runs().map(|(_, run)| run.anchor))
        .filter(|&id| tree.get(id).is_some())
        .flat_map(|id| iter::once(id).chain(tree.ancestors(id)))
        .collect();
    assert!(
        tree.len() <= held.len().max(1),
        "a slot stands, held by nothing: {} of the Tree's {} slots are held",
        held.len(),
        tree.len(),
    );
    // Asked at any instant: a word counts nothing from it.
    let now = Instant::now();
    for watch in engine.watches() {
        assert_eq!(
            watch.label(),
            watch.state(now).label(),
            "a watch's word alone is not its state's: {watch:?}",
        );
    }
}

/// The entries a watch whose mask is `events` claims of `listing`, read at `dir`, and of each below
/// it, by path, beside the classes it claims each for: a directory read for the mask's `structure`
/// and a file for all else the mask holds, neither where that is nothing; and, under a mask that
/// holds `structure`, a mount point, on another device than its listing, for no class.
fn entry_claims(
    dir: &Path, listing: &DirSnapshot, events: ClassSet,
) -> BTreeMap<PathBuf, ClassSet> {
    let device = listing.root_metadata().fs_id().device();
    let mut claims = BTreeMap::new();
    for (name, entry) in listing.entries() {
        let path = dir.join(name.as_str());
        let classes = match entry {
            ChildEntry::Leaf(leaf) if leaf.kind() == EntryKind::File => {
                events - ClassSet::STRUCTURE
            }
            ChildEntry::Dir(DirChild::Covered(below)) => {
                claims.append(&mut entry_claims(&path, below, events));
                events & ClassSet::STRUCTURE
            }
            ChildEntry::Dir(DirChild::Uncovered(fs_id))
                if events.contains(ClassSet::STRUCTURE) && fs_id.device() != device =>
            {
                claims.insert(path, ClassSet::EMPTY);
                continue;
            }
            ChildEntry::Leaf(_) | ChildEntry::Dir(DirChild::Uncovered(_) | DirChild::Denied(_)) => {
                continue;
            }
        };
        if !classes.is_empty() {
            claims.insert(path, classes);
        }
    }
    claims
}

#[cfg(test)]
mod tests {
    //! Each rule trips on a breach forged on an engine as a step leaves it, for no step leaves one;
    //! but for the two over the sets the registry files a watch in, which it alone writes, and the
    //! last, over two readings of one state.

    use super::assert_invariants;
    use crate::step::Step;
    use crate::testkit::{Harness, NO_EVENTS, PRESSURE, anchor_request, moment};
    use crate::tree::ClaimKey;
    use crate::{Engine, Input};
    use specter_core::testkit::watch_name;
    use specter_core::{ClassSet, ResourceId, SubtreeScan, WatchId, WatchRequest};
    use std::sync::Arc;
    use std::time::Instant;

    /// `w` on `/d/w`, hearing its listings.
    fn request() -> WatchRequest {
        WatchRequest { events: ClassSet::STRUCTURE, ..anchor_request("w", "/d/w") }
    }

    /// [`request`]'s watch, at rest over the directory `a` it lists.
    fn resting() -> Harness {
        let mut harness = Harness::new(["/d/w/a/"]);
        harness.attach(request());
        harness.read("w");
        harness
    }

    /// [`resting`]'s watch, told of an entry made in its tree, the read of it in flight.
    fn reading() -> Harness {
        let mut harness = resting();
        harness.edit(|disk| disk.create("/d/w/b"));
        harness.advance_to_read("w");
        harness
    }

    /// The engine `harness` leaves, its watch `w`, and the slots of `/d` and `/d/w`.
    fn engine_of(harness: Harness) -> (Engine, WatchId, ResourceId, ResourceId) {
        let watch = harness.watch("w").id();
        let mut engine = harness.into_engine();
        let root = engine.tree.ensure_root();
        let d = engine.tree.find(root, "d").expect("a slot its claim holds");
        let w = engine.tree.find(d, "w").expect("its anchor's");
        (engine, watch, d, w)
    }

    /// The engine `harness` leaves, its watch's burst drained over a read in flight, which no answer
    /// concluded.
    fn drained(harness: Harness) -> Engine {
        let (mut engine, watch, ..) = engine_of(harness);
        let mut step = Step::new(moment(Instant::now()));
        engine.lend(watch, &mut step, |state, turn| state.drain_burst(turn));
        engine
    }

    /// A watch gone from the registry, its claims left behind.
    #[test]
    #[should_panic(expected = "a claim outlives its watch: Prefix(")]
    fn a_claim_that_outlives_its_watch() {
        let (mut engine, watch, ..) = engine_of(resting());
        engine.watches.remove(&mut engine.tree, watch);
        assert_invariants(&engine);
    }

    /// A watch that waits for its anchor's name, its anchor's claim awaiting an answer past the
    /// round.
    #[test]
    #[should_panic(expected = "a claim is not where its watch says: Anchor(")]
    fn an_anchors_claim_whose_watch_holds_no_anchor() {
        let mut harness = Harness::new(["/d/"]);
        harness.attach(anchor_request("w", "/d/w"));
        let (mut engine, watch, _, w) = engine_of(harness);
        let _ = engine.tree.claim(w, ClaimKey::Anchor(watch), NO_EVENTS);
        assert_invariants(&engine);
    }

    /// A watch that holds its anchor, `/d/w`, and claims `/d` as one.
    #[test]
    #[should_panic(expected = "a claim is not where its watch says: Anchor(")]
    fn an_anchors_claim_off_its_watchs_anchor() {
        let (mut engine, watch, d, _) = engine_of(resting());
        let _ = engine.tree.claim(d, ClaimKey::Anchor(watch), NO_EVENTS);
        assert_invariants(&engine);
    }

    /// A watch that stands on `/d`, its claim on `/`, which it left, kept.
    #[test]
    #[should_panic(expected = "a claim is not where its watch says: Prefix(")]
    fn a_claim_above_an_anchor_off_its_prefix() {
        let (mut engine, watch, ..) = engine_of(resting());
        let root = engine.tree.ensure_root();
        let _ = engine.tree.claim(root, ClaimKey::Prefix(watch), ClassSet::STRUCTURE);
        assert_invariants(&engine);
    }

    /// A watch whose view lists `a` alone, with a claim on `b`.
    #[test]
    #[should_panic(expected = "the entries a watch claims are not those its view takes: ")]
    fn an_entrys_claim_on_one_its_view_does_not_list() {
        let (mut engine, watch, _, w) = engine_of(resting());
        let b = engine.tree.ensure_child(w, "b");
        let _ = engine.tree.claim(b, ClaimKey::Entry(watch), NO_EVENTS);
        assert_invariants(&engine);
    }

    /// A watch whose view lists `a` as read, its claim there let go.
    #[test]
    #[should_panic(expected = "the entries a watch claims are not those its view takes: ")]
    fn a_directory_its_view_lists_as_read_with_no_claim() {
        let (mut engine, watch, _, w) = engine_of(resting());
        let a = engine.tree.find(w, "a").expect("a slot its claim holds");
        let _ = engine.tree.release(a, ClaimKey::Entry(watch));
        assert_invariants(&engine);
    }

    /// A watch that hears listings, its claim on the directory `a` for its files' content too.
    #[test]
    #[should_panic(expected = "the entries a watch claims are not those its view takes: ")]
    fn an_entrys_claim_for_a_class_it_cannot_say() {
        let (mut engine, watch, _, w) = engine_of(resting());
        let a = engine.tree.find(w, "a").expect("a slot its claim holds");
        let _ = engine.tree.claim(a, ClaimKey::Entry(watch), ClassSet::SUBTREE_CHANGES);
        assert_invariants(&engine);
    }

    /// A watch that stands on `/d`, its claim there let go.
    #[test]
    #[should_panic(expected = "a watch stands on a directory it claims no watch on: ")]
    fn a_prefix_its_watch_does_not_claim() {
        let (mut engine, watch, d, _) = engine_of(resting());
        let _ = engine.tree.release(d, ClaimKey::Prefix(watch));
        assert_invariants(&engine);
    }

    /// A watch that holds its anchor, its claim there let go.
    #[test]
    #[should_panic(expected = "a watch holds its anchor and claims no watch there: ")]
    fn a_held_anchor_its_watch_does_not_claim() {
        let (mut engine, watch, _, w) = engine_of(resting());
        let _ = engine.tree.release(w, ClaimKey::Anchor(watch));
        assert_invariants(&engine);
    }

    /// A watch rebound to a request it does not sit as, its scan another.
    #[test]
    #[should_panic(expected = "a watch reads its tree under another scan than its request's: ")]
    fn a_scan_other_than_its_requests() {
        let (mut engine, ..) = engine_of(resting());
        let scan = SubtreeScan { hidden: true, ..SubtreeScan::default() };
        let _ = engine.watches.rebind(&Arc::new(WatchRequest { scan, ..request() }));
        assert_invariants(&engine);
    }

    /// A watch rebound to a request it does not sit as, its mask another.
    #[test]
    #[should_panic(expected = "a watch hears its anchor by other classes than its request's: ")]
    fn a_mask_other_than_its_requests() {
        let (mut engine, ..) = engine_of(resting());
        let events = ClassSet::CONTENT;
        let _ = engine.watches.rebind(&Arc::new(WatchRequest { events, ..request() }));
        assert_invariants(&engine);
    }

    /// A watch that holds its anchor, at rest, the slot's watch refused.
    #[test]
    #[should_panic(expected = "a watch holds its anchor, whose slot is unbound: ")]
    fn a_held_anchor_whose_slot_is_unbound() {
        let (mut engine, _, _, w) = engine_of(resting());
        let _ = engine.tree.refuse(w, PRESSURE);
        assert_invariants(&engine);
    }

    /// A watch that drains, an `absorb` window taking its burst in.
    #[test]
    #[should_panic(expected = "a watch drains for a run it will not start: ")]
    fn a_draining_watch_whose_burst_folds() {
        let mut harness = reading();
        harness.step(Input::ArmAbsorb { watch: watch_name("w"), duration: None });
        assert_invariants(&drained(harness));
    }

    /// A watch that drains, nothing nested in its tree.
    #[test]
    #[should_panic(expected = "a watch drains, held by nothing: ")]
    fn a_draining_watch_held_by_nothing() {
        assert_invariants(&drained(reading()));
    }

    /// A slot below `/d` that no claim, no watch and no slot below it holds.
    #[test]
    #[should_panic(expected = "a slot stands, held by nothing: 4 of the Tree's 5 slots are held")]
    fn a_slot_held_by_nothing() {
        let (mut engine, _, d, _) = engine_of(resting());
        engine.tree.ensure_child(d, "v");
        assert_invariants(&engine);
    }

    /// A slot below `/d` whose one claim, refused, was released, and which no reap took: the refusal
    /// that stands on it holds nothing.
    #[test]
    #[should_panic(expected = "a slot stands, held by nothing: 4 of the Tree's 5 slots are held")]
    fn a_refused_slot_held_by_nothing() {
        let (mut engine, watch, d, _) = engine_of(resting());
        let v = engine.tree.ensure_child(d, "v");
        let key = ClaimKey::Entry(watch);
        let _ = engine.tree.claim(v, key, NO_EVENTS);
        let _ = engine.tree.refuse(v, PRESSURE);
        let _ = engine.tree.release(v, key);
        assert_invariants(&engine);
    }
}
