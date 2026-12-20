//! What every step leaves true of the engine, asserted after each step a testkit driver takes.

use crate::Engine;
use crate::coverage::is_held;
use crate::model::ClaimKey;
use specter_core::{ScanPath, listing_at};

/// Panics, naming the breach and its slot, as a step left `engine` with:
/// - a claim on a slot's watch that is not where its watch says:
///   - any claim, under a number the registry lacks: it outlives its watch;
///   - an anchor's, on a slot other than its watch's anchor, or on one its watch does not hold;
///   - the one above an anchor, on a directory other than its watch's prefix;
///   - a descendant's, on an entry its watch's view does not list;
/// - a watch whose anchor's slot spells its path otherwise: the watch keeps the path it was founded
///   on, and the Tree joins the slot's from its segments;
/// - a draining watch that nothing holds (`is_held`): each edge at which a hold drops rests what
///   drained for it.
///
/// It holds after [`Engine::step`], whose round answers every ask; not after `Engine::dispatch`
/// alone, where an anchor's claim and the one above an anchor may await their answers.
pub fn assert_invariants(engine: &Engine) {
    let Engine { tree, watches, .. } = engine;
    for id in tree.bound().chain(tree.unbound()) {
        let resource = tree.get(id).expect("a claimed slot is live");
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
                            listing_at(view, above)?.entries().get(*name)
                        })
                        .is_some(),
                },
                "a claim is not where its watch says: {key:?} on {path}",
            );
        }
    }
    for (id, watch) in watches.iter() {
        assert!(
            tree.get(watch.anchor())
                .is_some_and(|anchor| anchor.path().as_os_str() == watch.path().as_os_str()),
            "a watch's path is not its anchor's: {id:?} on {}",
            watch.path().display(),
        );
    }
    let mut scratch = ScanPath::default();
    for (id, watch) in watches.iter().filter(|(_, watch)| watch.state().is_draining()) {
        assert!(
            is_held(tree, watches, watch, &mut scratch),
            "a watch drains, held by nothing: {id:?} on {}",
            watch.path().display(),
        );
    }
}

#[cfg(test)]
mod tests {
    //! Each rule trips on a breach forged on the model, as no step leaves one.

    use super::assert_invariants;
    use crate::Engine;
    use crate::model::{ActiveBurst, ClaimKey, PreFirePhase, Watch, WatchState};
    use crate::testkit::{NO_EVENTS, anchor_request, timer, unit_pre};
    use specter_core::testkit::dir_snapshot;
    use specter_core::{ClassSet, EntryKind, ResourceId, ResourceKind, WatchId};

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
        let _ = live.materialize_anchor(ResourceKind::Dir);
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
        let _ = live.materialize_anchor(ResourceKind::Dir);
        live.install_view_dir(dir_snapshot(&[("a", EntryKind::File, 1)]));
        let b = engine.tree.ensure_child(w, "b").expect("a live /d/w");
        let _ = engine.tree.claim(b, ClaimKey::Descendant(watch), NO_EVENTS);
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

    /// A watch that holds its anchor, `/d/w`, draining with nothing nested in its tree.
    #[test]
    #[should_panic(expected = "a watch drains, held by nothing: ")]
    fn a_draining_watch_held_by_nothing() {
        let (mut engine, watch, _, _) = watch_at_d_w();
        let live = engine.watches.get_mut(watch).expect("an attached watch");
        let _ = live.materialize_anchor(ResourceKind::Dir);
        let draining = unit_pre(PreFirePhase::Draining, timer(1));
        live.transition_state(WatchState::Active(ActiveBurst::PreFire(Box::new(draining))));
        assert_invariants(&engine);
    }
}
