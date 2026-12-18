//! What every step leaves true of the engine, asserted after each step a testkit driver takes.

use crate::Engine;
use crate::coverage::is_held;
use crate::model::ContribKey;
use specter_core::{ScanPath, listing_at};

/// Panics, naming the breach and its slot, as a step left `engine` with:
/// - a claim on a slot's watch that is not where its watch says:
///   - any claim, under a number the map lacks: it outlives its watch;
///   - an anchor's, on a slot other than its Profile's anchor, or on one its Profile does not hold;
///   - the one above an anchor, on a directory other than its Profile's prefix;
///   - a descendant's, on an entry its Profile's view does not list;
/// - a draining watch that nothing holds (`is_held`): each edge at which a hold drops rests what
///   drained for it.
///
/// It holds after [`Engine::step`], whose round answers every ask; not after `Engine::dispatch`
/// alone, where an anchor's claim and the one above an anchor may await their answers.
pub fn assert_invariants(engine: &Engine) {
    let Engine { tree, profiles, subs, .. } = engine;
    for id in tree.bound().chain(tree.unbound()) {
        let resource = tree.get(id).expect("a claimed slot is live");
        for &key in resource.contributions().keys() {
            let (ContribKey::Anchor(profile)
            | ContribKey::Prefix(profile)
            | ContribKey::Descendant(profile)) = key;
            let path = resource.path().display();
            let Some(holder) = profiles.get(profile) else {
                panic!("a claim outlives its watch: {key:?} on {path}");
            };
            assert!(
                match key {
                    ContribKey::Anchor(_) => {
                        holder.state().holds_anchor() && holder.resource() == id
                    }
                    ContribKey::Prefix(_) => holder.prefix() == Some(id),
                    ContribKey::Descendant(_) => holder
                        .view_dir()
                        .zip(tree.names_between(holder.resource(), id))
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
    let mut scratch = ScanPath::default();
    for (id, profile) in profiles.iter().filter(|(_, profile)| profile.state().is_draining()) {
        let anchor = tree.get(profile.resource()).expect("a draining watch's anchor is live");
        let (_, sub) = subs.at(id).expect("a draining watch holds its Sub");
        assert!(
            is_held(tree, profiles, profile, &sub.name, &mut scratch),
            "a watch drains, held by nothing: {id:?} on {}",
            anchor.path().display()
        );
    }
}

#[cfg(test)]
mod tests {
    //! Each rule trips on a breach forged on the model, as no step leaves one.

    use super::assert_invariants;
    use crate::Engine;
    use crate::model::{
        ActiveBurst, ContribKey, PreFirePhase, Profile, ProfileIdentity, ProfileState, Sub,
    };
    use crate::testkit::{MAX_SETTLE, NO_EVENTS, anchor_request, removed, timer, unit_pre};
    use specter_core::testkit::dir_snapshot;
    use specter_core::{
        ClassSet, DescentWitness, EntryKind, ProfileId, ResourceId, ResourceKind, SubtreeScan,
    };

    /// An engine whose one watch, `w`, anchored at `/d/w`, holds no anchor and no claim: the engine,
    /// the watch, and the slots of `/d` and `/d/w`.
    fn watch_at_d_w() -> (Engine, ProfileId, ResourceId, ResourceId) {
        let mut engine = Engine::new();
        let root = engine.tree.ensure_root();
        let d = engine.tree.ensure_child(root, "d").expect("a live /");
        let w = engine.tree.ensure_child(d, "w").expect("a live /d");
        let identity = ProfileIdentity::new(SubtreeScan::builder().build(), MAX_SETTLE, NO_EVENTS);
        let watch = Profile::new(w, identity, DescentWitness::Unobserved);
        let profile = engine.profiles.attach(&mut engine.tree, watch);
        let parameters = anchor_request("w", "/d/w").parameters;
        engine.subs.insert(Sub::declared(profile, "w".into(), parameters));
        (engine, profile, d, w)
    }

    /// A watch gone from the map, its claim on the directory it stood on left behind.
    #[test]
    #[should_panic(expected = "a claim outlives its watch: Prefix(")]
    fn a_claim_that_outlives_its_watch() {
        let (mut engine, profile, d, _) = watch_at_d_w();
        let _ = engine.tree.claim(d, ContribKey::Prefix(profile), ClassSet::STRUCTURE);
        let _ = engine.profiles.detach(&mut engine.tree, profile, removed());
        assert_invariants(&engine);
    }

    /// A watch that holds no anchor, its anchor's claim awaiting an answer past the round.
    #[test]
    #[should_panic(expected = "a claim is not where its watch says: Anchor(")]
    fn an_anchors_claim_whose_watch_holds_no_anchor() {
        let (mut engine, profile, _, w) = watch_at_d_w();
        let _ = engine.tree.claim(w, ContribKey::Anchor(profile), NO_EVENTS);
        assert_invariants(&engine);
    }

    /// A watch that holds its anchor, `/d/w`, its anchor's claim on `/d`.
    #[test]
    #[should_panic(expected = "a claim is not where its watch says: Anchor(")]
    fn an_anchors_claim_off_its_watchs_anchor() {
        let (mut engine, profile, d, _) = watch_at_d_w();
        let watch = engine.profiles.get_mut(profile).expect("an attached watch");
        let _ = watch.materialize_anchor(ResourceKind::Dir);
        let _ = engine.tree.claim(d, ContribKey::Anchor(profile), NO_EVENTS);
        assert_invariants(&engine);
    }

    /// A watch that stands on `/d`, its claim on `/`, which it left, kept.
    #[test]
    #[should_panic(expected = "a claim is not where its watch says: Prefix(")]
    fn a_claim_above_an_anchor_off_its_prefix() {
        let (mut engine, profile, d, _) = watch_at_d_w();
        let root = engine.tree.ensure_root();
        let _ = engine.tree.claim(root, ContribKey::Prefix(profile), ClassSet::STRUCTURE);
        let _ = engine.profiles.get_mut(profile).expect("an attached watch").replace_prefix(d);
        assert_invariants(&engine);
    }

    /// A watch whose view lists `a` alone, with a claim on `b`.
    #[test]
    #[should_panic(expected = "a claim is not where its watch says: Descendant(")]
    fn a_descendants_claim_on_an_entry_its_view_does_not_list() {
        let (mut engine, profile, _, w) = watch_at_d_w();
        let watch = engine.profiles.get_mut(profile).expect("an attached watch");
        let _ = watch.materialize_anchor(ResourceKind::Dir);
        watch.install_view_dir(dir_snapshot(&[("a", EntryKind::File, 1)]));
        let b = engine.tree.ensure_child(w, "b").expect("a live /d/w");
        let _ = engine.tree.claim(b, ContribKey::Descendant(profile), NO_EVENTS);
        assert_invariants(&engine);
    }

    /// A watch that holds its anchor, `/d/w`, draining with nothing nested in its tree.
    #[test]
    #[should_panic(expected = "a watch drains, held by nothing: ")]
    fn a_draining_watch_held_by_nothing() {
        let (mut engine, profile, _, _) = watch_at_d_w();
        let watch = engine.profiles.get_mut(profile).expect("an attached watch");
        let _ = watch.materialize_anchor(ResourceKind::Dir);
        let draining = unit_pre(PreFirePhase::Draining, timer(1));
        watch.transition_state(ProfileState::Active(ActiveBurst::PreFire(Box::new(draining))));
        assert_invariants(&engine);
    }
}
