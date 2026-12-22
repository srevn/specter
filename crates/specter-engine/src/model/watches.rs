//! The registry: every watch under its number, found by its name, a match under its dynamic watch,
//! a burst by when it is due and a draining one among those that drain; the edges that write a burst
//! and file its watch by it; and the runs kept past their watches.
//!
//! A watch's slot records it ([`Tree::anchored`]) from its filing, and goes on recording its number
//! for a run kept past it until that run ends ([`OrphanRun`]). The registry alone writes the record
//! — [`Watches::insert`], [`Watches::remove`] and [`Watches::note_orphan_completion`] — and
//! [`Watches::anchored_at`] is its one reader.

use crate::model::anchor::HeldAnchor;
use crate::model::burst::{
    ActiveBurst, AwaitVerdict, PreFireBurst, Reach, Run, RunEnd, StableReason,
};
use crate::model::probe::ProbeSlot;
use crate::model::reaction::{DISCOVERY_SETTLE, Reaction, WatchOrigin};
use crate::model::tree::Tree;
use crate::model::watch::Watch;
use slotmap::SlotMap;
use specter_core::{
    CorrelationId, EffectOutcome, EntryPath, ProofObligation, ResourceId, ResourceKind, SettleSpec,
    StateLabel, WatchId, WatchParameters, WatchRef,
};
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Instant;

/// A run whose watch left while its commands ran: what the engine still answers for. It holds no
/// claim and no view, so nothing said of its tree reaches it. Its completions count it down
/// ([`Watches::note_orphan_completion`]), and it holds back what its watch's run held, and a watch
/// of its name ([`crate::coverage::holding_runs`]).
#[derive(Debug)]
pub(crate) struct OrphanRun {
    /// The watch as a line says it: `run_failed` and `watch_reaped` at the run's end, and `held by
    /// … (removed; its commands still run)`.
    pub(crate) watch: WatchRef,
    /// Where the watch stood: the slot that lists the run's number until it ends, and the place the
    /// hold climbs from.
    pub(crate) anchor: ResourceId,
    /// The kind the watch held of its anchor, the holder's place read as it.
    pub(crate) kind: ResourceKind,
    pub(super) run: Run,
}

/// Verdict of one `EffectComplete` against a run kept past its watch.
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum OrphanVerdict {
    /// Counted; the run has more in flight.
    Decremented,
    /// Its last completion: the watch it was, and how its commands ended. The run is gone.
    Ended(WatchRef, RunEnd),
    /// No run is kept under the number, or the one kept did not mint the Effect.
    Unawaited,
}

/// Every watch, under the number its filing mints, and four indices: a watch's name and a match's
/// dynamic watch ([`Watch::minted_by`]), each keyed on a field no edge writes after [`Self::insert`],
/// so `insert` and [`Self::remove`] are the only writers of each; and the bursts that are due and
/// the watches whose burst drains, each filed by the edges that write a burst ([`Self::write_burst`])
/// and taken out by `remove`. A watch, or its burst, assigned whole through [`Self::get_mut`] is
/// the one write no index follows.
///
/// - `by_name` resolves a name to its number, a match's among them: the config validator reserves
///   the `@` byte, so a `[[watch]].name` never carries one and a match's `<template_name>@<path>`
///   always does — the two populations are disjoint by construction, and their union is unique.
///   Readers that tell them apart read [`Watch::minted_by`], as [`Self::requested`] and
///   [`Self::find_requested`] do.
/// - `minted` holds each dynamic watch's matches, each at its slot ([`Self::minted`]): a pass is
///   two differences over slots, and the key says it. An entry leaves with its last member, and a
///   dynamic watch after its matches, so a match's dynamic watch is one the registry holds.
///
/// A second watch under one name, or a second match of one dynamic watch at a slot, is loud in a
/// debug build — `insert`'s asserts — and unreachable in correct operation: a set of watches holds
/// one request a name, attached only where no watch a request made holds it, a pass's dedup reads
/// the slot's match before it mints one ([`Self::minted_at`]), and the `@` keeps the two names apart.
/// A release build's breach is contained by `remove`'s number-checked clears: each index is
/// last-writer-wins, so a name or a slot resolves to the later number, and the check refuses to clear
/// that mapping when the earlier is removed. The shadowed watch is not inert: filed under its number,
/// it runs on its verdicts until it is removed; a shadowed match is in no set, so its dynamic watch
/// can leave before it, and its next read through it is the registry's panic.
#[derive(Debug, Default)]
pub(crate) struct Watches {
    /// Every watch, under its number: the store the indices find a watch in.
    by_number: SlotMap<WatchId, Watch>,
    by_name: BTreeMap<Arc<str>, WatchId>,
    minted: BTreeMap<WatchId, BTreeMap<ResourceId, WatchId>>,
    /// The bursts that are due, each at its instant ([`crate::model::WatchState::due`]) and then by
    /// its watch's number: the order [`crate::Engine::on_due`] takes them in.
    due: BTreeSet<(Instant, WatchId)>,
    /// The watches whose burst drains ([`crate::model::WatchState::is_draining`]), in their numbers'
    /// order, as [`Self::iter`] yields them: the sweep rests them in the order a scan of every watch
    /// would.
    draining: BTreeSet<WatchId>,
    /// The runs kept past their watches, each under its watch's number, which its anchor's slot lists
    /// until the run ends: the slot stands for the hold to climb from.
    orphan_runs: BTreeMap<WatchId, OrphanRun>,
}

impl Watches {
    /// File `watch` under the number it mints, by its name and, a match, under its dynamic watch,
    /// which the registry holds, and on its anchor's slot ([`Tree::attach_watch`]), beside every
    /// watch already anchored there. It holds no burst, loud in a debug build where it does: a burst
    /// is born through [`Self::start_burst`], which files the watch by it.
    ///
    /// Panics if its anchor is stale (no live Tree slot): the engine makes the slot first.
    pub(crate) fn insert(&mut self, tree: &mut Tree, watch: Watch) -> WatchId {
        let id = self.by_number.insert(watch);
        let watch = &self.by_number[id];
        debug_assert!(
            watch.state().burst().is_none(),
            "a watch filed in a burst: {:?}",
            watch.name(),
        );
        debug_assert!(
            !self.by_name.contains_key(watch.name()),
            "a duplicate name escaped its filing: {:?}",
            watch.name(),
        );
        self.by_name.insert(Arc::clone(watch.name()), id);
        if let Some(template) = watch.minted_by() {
            // Both facts a match's read stands on ([`Self::parameters`]).
            debug_assert!(
                self.by_number
                    .get(template)
                    .is_some_and(|dynamic| matches!(dynamic.reaction(), Reaction::Mint { .. })),
                "a match of no dynamic watch the registry holds (template = {template:?})",
            );
            let shadowed = self.minted.entry(template).or_default().insert(watch.anchor(), id);
            debug_assert!(
                shadowed.is_none(),
                "a second match of one dynamic watch at a slot (template = {template:?})",
            );
        }
        tree.attach_watch(watch.anchor(), id);
        id
    }

    /// `id` leaves the store and each index. A run it awaits is kept under its number at its anchor,
    /// whose slot goes on listing the number; anything else of it is dropped, and its slot forgets
    /// it and is reaped where nothing else holds it ([`Tree::try_reap`]).
    ///
    /// A dynamic watch leaves after its matches, which read their parameters through it
    /// ([`Self::parameters`]): one that still holds a match is kept, in every build, a breach of
    /// its one caller's order ([`crate::Engine::detach`]) loud in a debug one.
    ///
    /// The caller cancels its read and lets go of its claims first: a read in flight panics where
    /// it is dropped, and a claim under a number the registry lacks is a kernel watch nothing lets
    /// go.
    pub(crate) fn remove(&mut self, tree: &mut Tree, id: WatchId) {
        if self.minted.contains_key(&id) {
            debug_assert!(false, "a dynamic watch leaves after its matches (watch = {id:?})");
            return;
        }
        let Some(watch) = self.by_number.remove(id) else {
            return;
        };
        if let Some(at) = watch.state().due() {
            self.due.remove(&(at, id));
        }
        self.draining.remove(&id);
        if self.by_name.get(watch.name()) == Some(&id) {
            self.by_name.remove(watch.name());
        }
        if let Some(template) = watch.minted_by()
            && let Entry::Occupied(mut minted) = self.minted.entry(template)
        {
            if minted.get().get(&watch.anchor()) == Some(&id) {
                minted.get_mut().remove(&watch.anchor());
            }
            if minted.get().is_empty() {
                minted.remove();
            }
        }
        let anchor = watch.anchor();
        match watch.into_orphan_run(id) {
            Some(run) => {
                self.orphan_runs.insert(id, run);
            }
            None => {
                tree.detach_watch(anchor, id);
                tree.try_reap(anchor);
            }
        }
    }

    #[must_use]
    pub(crate) fn get(&self, id: WatchId) -> Option<&Watch> {
        self.by_number.get(id)
    }

    pub(crate) fn get_mut(&mut self, id: WatchId) -> Option<&mut Watch> {
        self.by_number.get_mut(id)
    }

    /// `burst` is born of `id`, at rest or in place of a burst it holds, which drops here. A watch
    /// without its anchor is left as it is, and `burst` drops: it leaves `Pending` by
    /// [`Watch::hold_anchor`] alone.
    pub(crate) fn start_burst(&mut self, id: WatchId, burst: Box<PreFireBurst>) {
        self.write_burst(id, |watch| {
            watch.held_mut().map(|held| held.burst = Some(ActiveBurst::PreFire(burst)))
        });
    }

    /// `id`'s burst holds no walk, and rests for the read it takes next ([`PreFireBurst::rest`],
    /// under the `settle` its bursts are timed by) until that read is due.
    pub(crate) fn rest_burst(&mut self, id: WatchId) {
        // Read before the watch is lent: a match's is its dynamic watch's.
        let Some(settle) = self.by_number.get(id).map(|watch| self.settle_spec(watch).settle)
        else {
            return;
        };
        self.write_burst(id, |watch| {
            watch.pre_fire_burst_mut().map(|burst| burst.rest_again(settle))
        });
    }

    /// `id`'s burst sends a read of `reach` at `sent`, under `slot`: the walk rooted at `root`, to
    /// read `obligation`. An armed slot that finds no burst to hold it drops armed, and panics.
    pub(crate) fn send_read(
        &mut self, id: WatchId, reach: Reach, slot: ProbeSlot, root: EntryPath,
        obligation: ProofObligation, sent: Instant,
    ) {
        self.write_burst(id, |watch| {
            watch
                .pre_fire_burst_mut()
                .map(|burst| burst.send_read(reach, slot, root, obligation, sent))
        });
    }

    /// `id`'s burst concluded, and its run is held back.
    pub(crate) fn drain_burst(&mut self, id: WatchId) {
        self.write_burst(id, |watch| watch.pre_fire_burst_mut().map(PreFireBurst::drain));
    }

    /// `id`'s burst's bound is reached.
    pub(crate) fn reach_deadline(&mut self, id: WatchId) {
        self.write_burst(id, |watch| watch.pre_fire_burst_mut().map(PreFireBurst::reach_deadline));
    }

    /// `id`'s burst, concluded by `reason`, crosses its fire, awaiting `run`
    /// ([`PreFireBurst::into_post_fire`]): a watch that holds no burst before its fire is left as
    /// it is, loud in a debug build.
    pub(crate) fn fire_burst(&mut self, id: WatchId, run: Run, reason: &StableReason) {
        let fired = self.write_burst(id, |watch| {
            let held = watch.held_mut()?;
            match held.burst.take() {
                Some(ActiveBurst::PreFire(burst)) => {
                    let fired = burst.into_post_fire(run, reason);
                    held.burst = Some(ActiveBurst::PostFire(Box::new(fired)));
                    Some(())
                }
                kept => {
                    held.burst = kept;
                    None
                }
            }
        });
        debug_assert!(fired.is_some(), "fire_burst: no burst before its fire (watch = {id:?})");
    }

    /// `id`'s burst ends, on either side of its fire, and the watch rests. Returns whether it held
    /// one.
    #[must_use]
    pub(crate) fn finish_burst(&mut self, id: WatchId) -> bool {
        self.write_burst(id, |watch| watch.held_mut()?.burst.take()).is_some()
    }

    /// `id` holds its anchor no longer: hands back all it held of it, a burst it was in among it,
    /// which is filed nowhere from then on ([`Watch::lose_anchor`]). `None` where it held none.
    ///
    /// The caller cancels its read first: a read in flight panics where what was held is dropped.
    pub(crate) fn lose_anchor(&mut self, id: WatchId) -> Option<HeldAnchor> {
        self.write_burst(id, Watch::lose_anchor)
    }

    /// Lend `id`'s watch to `write`, an edge of its burst, and file the watch by the burst it then
    /// holds; hands back what `write` does. `None` for a number the registry lacks, and where the
    /// watch holds nothing the edge is of, which leaves it as it was.
    fn write_burst<R>(
        &mut self, id: WatchId, write: impl FnOnce(&mut Watch) -> Option<R>,
    ) -> Option<R> {
        let watch = self.by_number.get_mut(id)?;
        // Filed by its instant: what the burst was due at before the write keys what it leaves.
        let prior = watch.state().due();
        let written = write(watch);
        let due = watch.state().due();
        if due != prior {
            if let Some(at) = prior {
                self.due.remove(&(at, id));
            }
            if let Some(at) = due {
                self.due.insert((at, id));
            }
        }
        if watch.state().is_draining() {
            self.draining.insert(id);
        } else {
            self.draining.remove(&id);
        }
        written
    }

    /// Every watch, in its number's order.
    pub(crate) fn iter(&self) -> impl Iterator<Item = (WatchId, &Watch)> {
        self.by_number.iter()
    }

    /// Each watch a request made, by name: a dynamic watch among them, and no match.
    pub(crate) fn requested(&self) -> impl Iterator<Item = (WatchId, &Watch)> {
        self.by_name
            .values()
            .map(|&id| (id, self.by_number.get(id).expect("by_name and by_number move in step")))
            .filter(|(_, watch)| watch.minted_by().is_none())
    }

    /// The watch a request made under `name`; `None` where none holds it, or a match does.
    #[must_use]
    pub(crate) fn find_requested(&self, name: &str) -> Option<WatchId> {
        let id = self.find_by_name(name)?;
        let watch = self.by_number.get(id).expect("by_name and by_number move in step");
        watch.minted_by().is_none().then_some(id)
    }

    /// The number of the watch named `name`, a match among them; `None` where no watch holds it.
    #[must_use]
    pub(crate) fn find_by_name(&self, name: &str) -> Option<WatchId> {
        self.by_name.get(name).copied()
    }

    /// The matches `template` holds, each at its slot, in their slots' order; none for any other
    /// watch.
    pub(crate) fn minted(
        &self, template: WatchId,
    ) -> impl ExactSizeIterator<Item = (ResourceId, WatchId)> {
        self.minted.get(&template).map_or_default(BTreeMap::iter).map(|(&slot, &id)| (slot, id))
    }

    /// The match `template` holds at `slot`.
    #[must_use]
    pub(crate) fn minted_at(&self, template: WatchId, slot: ResourceId) -> Option<WatchId> {
        self.minted.get(&template)?.get(&slot).copied()
    }

    /// The watches `id` runs on, its matches in their slots' order: its own, or, a dynamic watch's,
    /// which runs nothing, each of its matches. None for a number the registry lacks.
    pub(crate) fn firing(&self, id: WatchId) -> impl Iterator<Item = WatchId> {
        let own = self
            .by_number
            .get(id)
            .is_some_and(|watch| matches!(watch.reaction(), Reaction::Spawn { .. }))
            .then_some(id);
        own.into_iter().chain(self.minted(id).map(|(_, watch)| watch))
    }

    /// The bursts that are due, each at its instant and then by its watch's number.
    #[must_use]
    pub(crate) const fn due(&self) -> &BTreeSet<(Instant, WatchId)> {
        &self.due
    }

    /// The watches whose burst drains, in their numbers' order.
    pub(crate) fn draining(&self) -> impl Iterator<Item = (WatchId, &Watch)> {
        self.draining
            .iter()
            .map(|&id| (id, self.by_number.get(id).expect("draining and by_number move in step")))
    }

    /// What a watch of `origin` runs: its own parameters, or, a match's, those its dynamic watch
    /// stamps. A match's dynamic watch is one the registry holds, and a dynamic watch, from its
    /// filing to its removal ([`Self::insert`], [`Self::remove`]), so the read through it cannot
    /// miss.
    #[must_use]
    pub(crate) fn parameters<'a>(&'a self, origin: &'a WatchOrigin) -> &'a WatchParameters {
        match origin {
            WatchOrigin::Declared(parameters) => parameters,
            WatchOrigin::Minted { template } => {
                let Some(Reaction::Mint { spec, .. }) =
                    self.by_number.get(*template).map(Watch::reaction)
                else {
                    unreachable!(
                        "a match's dynamic watch is held, and mints (template = {template:?})"
                    );
                };
                spec.parameters()
            }
        }
    }

    /// What `watch`'s bursts are timed by: that of the parameters it runs ([`Self::parameters`]),
    /// or, a dynamic watch's, its walk's ([`DISCOVERY_SETTLE`]).
    #[must_use]
    pub(crate) fn settle_spec(&self, watch: &Watch) -> SettleSpec {
        match watch.reaction() {
            Reaction::Spawn { origin, .. } => self.parameters(origin).settle,
            Reaction::Mint { .. } => DISCOVERY_SETTLE,
        }
    }

    /// The watches anchored at `resource`, in their filing's order: no run kept past its watch among
    /// them.
    pub(crate) fn anchored_at(
        &self, tree: &Tree, resource: ResourceId,
    ) -> impl Iterator<Item = (WatchId, &Watch)> {
        tree.anchored(resource).filter_map(|id| Some((id, self.by_number.get(id)?)))
    }

    /// The runs kept past their watches, in their numbers' order.
    pub(crate) fn orphan_runs(&self) -> impl Iterator<Item = &OrphanRun> {
        self.orphan_runs.values()
    }

    /// Count the completion of the Effect minted `correlation`, which ended as `outcome` says, toward
    /// the run kept under `id`. Its last takes the run out of the registry and its number off its
    /// anchor's slot, which is reaped where nothing else holds it.
    #[must_use]
    pub(crate) fn note_orphan_completion(
        &mut self, tree: &mut Tree, id: WatchId, correlation: CorrelationId, outcome: EffectOutcome,
    ) -> OrphanVerdict {
        let Entry::Occupied(mut orphan) = self.orphan_runs.entry(id) else {
            return OrphanVerdict::Unawaited;
        };
        match orphan.get_mut().run.note(correlation, outcome) {
            AwaitVerdict::Decremented => OrphanVerdict::Decremented,
            AwaitVerdict::Ended(end) => {
                let OrphanRun { watch, anchor, .. } = orphan.remove();
                tree.detach_watch(anchor, id);
                tree.try_reap(anchor);
                OrphanVerdict::Ended(watch, end)
            }
            AwaitVerdict::Unawaited => OrphanVerdict::Unawaited,
        }
    }

    #[must_use]
    pub(crate) fn len(&self) -> usize {
        self.by_number.len()
    }

    /// Count of what is at work, as `status` says it: each watch but those that read `idle` or
    /// `parked`, and each run kept past its watch, whose commands are still out — distinct from
    /// [`Self::len`], the watches' total. A watch that waits for a name of its path is counted,
    /// though nothing of it is in flight.
    ///
    /// O(N) over [`Self::iter`], which `specter status` can afford: it is operator-paced (single
    /// request, human latency tolerance).
    #[must_use]
    pub(crate) fn active_count(&self) -> usize {
        self.iter()
            .filter(|(_, watch)| {
                !matches!(watch.state().label(), StateLabel::Idle | StateLabel::Parked)
            })
            .count()
            + self.orphan_runs.len()
    }
}

#[cfg(test)]
mod tests {
    use super::{OrphanVerdict, Watches};
    use crate::model::anchor::DescentFinding;
    use crate::model::burst::{PreFireBurst, Reach, RunEnd, StableReason};
    use crate::model::debt::{EntryNotes, PathScope};
    use crate::model::probe::ProbeSlot;
    use crate::model::reaction::{DISCOVERY_SETTLE, Reaction, WatchOrigin};
    use crate::model::tree::Tree;
    use crate::model::watch::Watch;
    use crate::testkit::{
        MAX_SETTLE, SETTLE, anchor_request, batching_burst, discovery_request, opened, run,
    };
    use specter_core::{
        CorrelationId, DescentWitness, EffectOutcome, EffectScope, EntryPath, Failures, MintEntry,
        ProofObligation, ResourceId, ResourceKind, SettleSpec, SpawnSpec, StateLabel, Termination,
        WatchId, WatchParameters, WindowTrigger,
    };
    use std::num::NonZeroU32;
    use std::path::Path;
    use std::sync::Arc;
    use std::time::Instant;

    /// A Tree holding `/` and the slot `name` beneath it.
    fn tree_with(name: &str) -> (Tree, ResourceId) {
        let mut tree = Tree::default();
        let root = tree.ensure_root();
        let resource = tree.ensure_child(root, name).expect("a live /");
        (tree, resource)
    }

    /// The watch `name` a request declared at `resource`, as it is founded.
    fn declared(name: &str, resource: ResourceId) -> Watch {
        Watch::requested(resource, &anchor_request(name, "/w"))
    }

    /// The dynamic watch `name` at `resource`, as it is founded.
    fn dynamic(name: &str, resource: ResourceId) -> Watch {
        Watch::requested(resource, &discovery_request(name, "/srv/*"))
    }

    /// The match the dynamic watch `template`, which `watches` holds, mints at `resource`, the slot
    /// of `path`.
    fn minted(watches: &Watches, template: WatchId, resource: ResourceId, path: &str) -> Watch {
        let dynamic = watches.get(template).expect("a filed dynamic watch");
        Watch::minted(
            template,
            dynamic,
            resource,
            Arc::from(Path::new(path)),
            DescentWitness::Unobserved,
        )
        .expect("a dynamic watch mints")
    }

    #[test]
    fn insert_records_the_watch_on_its_slot() {
        let mut tree = Tree::default();
        let mut watches = Watches::default();
        let resource = tree.ensure_root();
        let watch = watches.insert(&mut tree, declared("w", resource));

        assert!(tree.anchored(resource).eq([watch]));
    }

    #[test]
    fn insert_anchors_resource_against_reap() {
        let (mut tree, resource) = tree_with("a");
        let mut watches = Watches::default();
        let _watch = watches.insert(&mut tree, declared("w", resource));

        assert!(!tree.try_reap(resource), "Watch-anchored resource must not reap");
    }

    /// A removal that keeps no run takes its number off its slot, and reaps the slot once nothing
    /// else holds it: not while another watch is anchored there.
    #[test]
    fn a_removal_that_keeps_no_run_unlists_it_and_reaps_its_slot() {
        let (mut tree, resource) = tree_with("a");
        let mut watches = Watches::default();
        let [first, second] =
            ["first", "second"].map(|name| watches.insert(&mut tree, declared(name, resource)));

        watches.remove(&mut tree, first);
        assert_eq!(watches.orphan_runs().count(), 0, "nothing of it is kept");
        assert!(tree.anchored(resource).eq([second]), "the other stays listed");
        watches.remove(&mut tree, second);
        assert!(tree.get(resource).is_none(), "the slot nothing holds is reaped");
    }

    /// A removal that keeps the run its watch awaits leaves the run's number listed at the anchor
    /// and the slot standing, though no watch is anchored there, and keeps the kind the watch held
    /// — a file's, where a directory would pass what a `pattern` refuses — said as the watch was.
    #[test]
    fn a_removal_that_keeps_a_run_leaves_its_number_listed_and_keeps_its_kind() {
        let (mut tree, resource) = tree_with("a.rs");
        let mut watches = Watches::default();
        let mut held = declared("w", resource);
        let _ = held.hold_anchor(ResourceKind::File);
        let watch = watches.insert(&mut tree, held);
        watches.start_burst(watch, Box::new(batching_burst()));
        watches.fire_burst(watch, run(1, 1), &StableReason::Natural);
        let reference = watches.get(watch).expect("filed").reference(watch);

        watches.remove(&mut tree, watch);
        assert!(tree.anchored(resource).eq([watch]), "its number stays listed");
        assert_eq!(watches.anchored_at(&tree, resource).count(), 0, "no watch is anchored there");
        assert!(!tree.try_reap(resource), "the slot stands");
        let [orphan] = watches.orphan_runs().collect::<Vec<_>>()[..] else {
            panic!("one run kept")
        };
        assert_eq!(
            (&orphan.watch, orphan.anchor, orphan.kind),
            (&reference, resource, ResourceKind::File)
        );
    }

    /// A run kept past its watch counts the completions it minted and none another run minted; its
    /// last hands back the watch it was and how its commands ended, takes its number off its slot,
    /// and lets the slot be reaped.
    #[test]
    fn an_orphan_run_counts_its_own_completions_and_its_last_lets_its_slot_go() {
        let (mut tree, resource) = tree_with("a");
        let mut watches = Watches::default();
        let mut held = declared("w", resource);
        let _ = held.hold_anchor(ResourceKind::Dir);
        let watch = watches.insert(&mut tree, held);
        watches.start_burst(watch, Box::new(batching_burst()));
        watches.fire_burst(watch, run(5, 2), &StableReason::Natural);
        let reference = watches.get(watch).expect("filed").reference(watch);
        watches.remove(&mut tree, watch);
        let mut complete = |correlation, outcome| {
            let correlation = CorrelationId::from(correlation);
            watches.note_orphan_completion(&mut tree, watch, correlation, outcome)
        };

        assert_eq!(complete(4, EffectOutcome::Ok), OrphanVerdict::Unawaited, "another run's");
        let stopped = EffectOutcome::Failed(Termination::Stopped);
        assert_eq!(complete(5, stopped), OrphanVerdict::Decremented);
        let failures = Some(Failures { count: NonZeroU32::MIN, last: Termination::Stopped });
        let end = RunEnd { commands: NonZeroU32::new(2).expect("two"), failures };
        assert_eq!(complete(6, EffectOutcome::Ok), OrphanVerdict::Ended(reference, end));
        assert_eq!(watches.orphan_runs().count(), 0, "the run is gone");
        assert!(tree.get(resource).is_none(), "and its slot with it");
    }

    #[test]
    fn a_slot_lists_every_watch_filed_at_it() {
        let mut tree = Tree::default();
        let mut watches = Watches::default();
        let resource = tree.ensure_root();

        let watch_a = watches.insert(&mut tree, declared("a", resource));
        let watch_b = watches.insert(&mut tree, declared("b", resource));

        assert_eq!(tree.anchored(resource).collect::<Vec<_>>(), [watch_a, watch_b]);
    }

    #[test]
    fn distinct_resources_get_distinct_watches() {
        let mut tree = Tree::default();
        let mut watches = Watches::default();
        let root = tree.ensure_root();
        let resource1 = tree.ensure_child(root, "a").expect("a live /");
        let resource2 = tree.ensure_child(root, "b").expect("a live /");

        let watch_a = watches.insert(&mut tree, declared("a", resource1));
        let watch_b = watches.insert(&mut tree, declared("b", resource2));
        assert_ne!(watch_a, watch_b);
        assert_eq!(watches.len(), 2);
    }

    /// [`Watches::active_count`] counts a watch by the word it reads: one that waits for a name of
    /// its path, and one in a burst; not one at rest, nor one that rests on a refusal.
    #[test]
    fn active_count_counts_a_watch_by_the_word_it_reads() {
        let mut tree = Tree::default();
        let mut watches = Watches::default();
        assert_eq!(watches.active_count(), 0, "empty ⇒ 0");

        let resource = tree.ensure_root();
        let watch = watches.insert(&mut tree, declared("w", resource));
        assert_eq!(watches.active_count(), 1, "one that has not come to rest reads pending");
        assert_eq!(watches.len(), 1, "len() counts every watch");

        let live = watches.get_mut(watch).expect("filed");
        let _ = live.wait_on(DescentFinding::Absent(resource));
        assert_eq!(watches.active_count(), 1, "one waiting for a name reads pending");

        let live = watches.get_mut(watch).expect("filed");
        let _ = live.wait_on(DescentFinding::Refused(resource));
        assert_eq!(watches.active_count(), 0, "one resting on a refusal reads parked");

        let live = watches.get_mut(watch).expect("filed");
        let _ = live.hold_anchor(ResourceKind::Dir);
        assert_eq!(watches.active_count(), 0, "one at rest is excluded");

        watches.start_burst(watch, Box::new(batching_burst()));
        assert_eq!(watches.active_count(), 1, "one in a burst is counted");
    }

    #[test]
    fn find_by_name_returns_some_for_match() {
        let (mut tree, resource) = tree_with("a");
        let mut watches = Watches::default();
        let watch = watches.insert(&mut tree, declared("build", resource));
        assert_eq!(watches.find_by_name("build"), Some(watch));
    }

    #[test]
    fn find_by_name_returns_none_for_absent() {
        let watches = Watches::default();
        assert!(watches.find_by_name("missing").is_none());
    }

    #[test]
    fn find_by_name_returns_none_after_remove() {
        let (mut tree, resource) = tree_with("a");
        let mut watches = Watches::default();
        let watch = watches.insert(&mut tree, declared("build", resource));
        watches.remove(&mut tree, watch);
        assert!(watches.find_by_name("build").is_none());
    }

    /// `by_name` indexes every watch whatever its origin — both an operator's name and a match's
    /// `<template_name>@<path>` resolve through `find_by_name`. The two populations are disjoint by
    /// the config validator's `@`-byte reservation, so their indexed union is unique.
    #[test]
    fn by_name_indexes_declared_watches_and_matches() {
        let (mut tree, resource) = tree_with("srv");
        let x = tree.ensure_child(resource, "x").expect("a live /srv");
        let mut watches = Watches::default();
        let foo = watches.insert(&mut tree, declared("foo", resource));
        let p = watches.insert(&mut tree, dynamic("p", resource));
        let x = watches.insert(&mut tree, minted(&watches, p, x, "/srv/x"));

        assert_eq!(watches.find_by_name("foo"), Some(foo), "a declared name resolves");
        assert_eq!(watches.find_by_name("p@/srv/x"), Some(x), "a match's name resolves");
        assert!(watches.find_by_name("nope").is_none(), "absent name yields None");
    }

    /// The watches a request made are each declared watch and each dynamic watch, by name, and no
    /// match, whichever way it is looked for.
    #[test]
    fn requested_leaves_out_a_dynamic_watchs_matches() {
        let (mut tree, resource) = tree_with("srv");
        let x = tree.ensure_child(resource, "x").expect("a live /srv");
        let mut watches = Watches::default();
        let disc = watches.insert(&mut tree, dynamic("disc", resource));
        let x = watches.insert(&mut tree, minted(&watches, disc, x, "/srv/x"));
        let build = watches.insert(&mut tree, declared("build", resource));

        let requested: Vec<WatchId> = watches.requested().map(|(id, _)| id).collect();
        assert_eq!(requested, [build, disc], "by name");
        assert_eq!(watches.find_requested("disc"), Some(disc));
        assert_eq!(
            watches.find_by_name("disc@/srv/x"),
            Some(x),
            "premise: the match holds its name"
        );
        assert_eq!(watches.find_requested("disc@/srv/x"), None, "a match");
    }

    /// `remove` drops a match's `by_name` entry just as a declared watch's.
    #[test]
    fn remove_clears_by_name_for_a_match() {
        let (mut tree, resource) = tree_with("srv");
        let x = tree.ensure_child(resource, "x").expect("a live /srv");
        let mut watches = Watches::default();
        let p = watches.insert(&mut tree, dynamic("p", resource));
        let x = watches.insert(&mut tree, minted(&watches, p, x, "/srv/x"));
        assert_eq!(watches.find_by_name("p@/srv/x"), Some(x));

        watches.remove(&mut tree, x);
        assert!(watches.find_by_name("p@/srv/x").is_none(), "its by_name entry dropped on remove");
    }

    /// A dynamic watch's matches follow the two edges: `insert` files a match among them and `remove`
    /// takes it out, the set leaving with its last member; and the dynamic watch leaves after them,
    /// kept while it holds one.
    #[test]
    fn a_dynamic_watchs_matches_follow_insert_and_remove_and_it_leaves_after_them() {
        let (mut tree, resource) = tree_with("srv");
        let [at_a, at_b] =
            ["a", "b"].map(|name| tree.ensure_child(resource, name).expect("a live /srv"));
        let mut watches = Watches::default();
        let disc = watches.insert(&mut tree, dynamic("disc", resource));
        let a = watches.insert(&mut tree, minted(&watches, disc, at_a, "/srv/a"));
        let b = watches.insert(&mut tree, minted(&watches, disc, at_b, "/srv/b"));
        let _ = watches.insert(&mut tree, declared("build", resource));
        assert_eq!(watches.minted(disc).collect::<Vec<_>>(), [(at_a, a), (at_b, b)]);

        watches.remove(&mut tree, a);
        assert_eq!(watches.minted(disc).collect::<Vec<_>>(), [(at_b, b)]);
        watches.remove(&mut tree, b);
        assert!(watches.minted.is_empty(), "no entry outlives the matches it holds");

        watches.remove(&mut tree, disc);
        assert!(watches.get(disc).is_none(), "the dynamic watch leaves after its matches");
    }

    /// What is due and the watches that drain follow the edges that write a burst, each filing the
    /// watch by what its burst then holds. A burst before its fire is due at its rest or at its
    /// bound, whichever falls first, at its rest alone once its bound is reached, and at nothing
    /// where it then rests for nothing; a drain files it as draining, and a rest, a read, a restart,
    /// a fire, an end, the anchor's loss and the watch's removal each take it out. An edge that finds
    /// no burst it is of writes nothing and files nothing, as does a start over a watch that holds
    /// no anchor.
    #[test]
    fn what_is_due_and_the_watches_that_drain_follow_the_edges_that_write_a_burst() {
        let (mut tree, resource) = tree_with("a");
        let mut watches = Watches::default();
        let mut held = declared("w", resource);
        let _ = held.hold_anchor(ResourceKind::Dir);
        let watch = watches.insert(&mut tree, held);
        let waiting = watches.insert(&mut tree, declared("v", resource));
        // Told nothing and asked for quiet by nothing: it rests until its birth.
        let t0 = Instant::now();
        let bound = t0 + MAX_SETTLE;
        let spec = SettleSpec { settle: SETTLE, max_settle: MAX_SETTLE };
        let born = || {
            let told = EntryNotes::default();
            Box::new(PreFireBurst::new(told, PathScope::default(), None, None, t0, spec))
        };
        let filed = |watches: &Watches| {
            let due: Vec<_> = watches.due().iter().copied().collect();
            (due, watches.draining().map(|(id, _)| id).collect::<Vec<_>>())
        };
        // A read of the whole tree whose answer no test takes: its slot is idle.
        let read = |watches: &mut Watches| {
            watches.send_read(
                watch,
                Reach::Close,
                ProbeSlot::default(),
                EntryPath::BASE,
                ProofObligation::WholeSubtree,
                t0,
            );
        };

        watches.rest_burst(watch);
        read(&mut watches);
        watches.drain_burst(watch);
        watches.reach_deadline(watch);
        assert!(!watches.finish_burst(watch), "a watch at rest ends no burst");
        watches.start_burst(waiting, born());
        let label = |id| watches.get(id).map(|watch| watch.state().label());
        assert_eq!(
            [watch, waiting].map(label),
            [Some(StateLabel::Idle), Some(StateLabel::Pending)]
        );
        assert_eq!(filed(&watches), (vec![], vec![]), "a miss files nothing");

        watches.start_burst(watch, born());
        assert_eq!(filed(&watches), (vec![(t0, watch)], vec![]), "a start: its rest");
        read(&mut watches);
        assert_eq!(filed(&watches), (vec![(bound, watch)], vec![]), "a read: its bound");
        watches.drain_burst(watch);
        assert_eq!(filed(&watches), (vec![(bound, watch)], vec![watch]), "a drain: its bound");
        read(&mut watches);
        assert_eq!(filed(&watches), (vec![(bound, watch)], vec![]), "a read takes it out");
        watches.drain_burst(watch);
        // Asked for quiet at its bound, through the burst's own borrow as a note asks: no edge.
        let burst = watches.get_mut(watch).and_then(Watch::pre_fire_burst_mut).expect("a burst");
        burst.opened = Some(opened(bound, WindowTrigger::Event));
        watches.rest_burst(watch);
        assert_eq!(
            filed(&watches),
            (vec![(bound, watch)], vec![]),
            "a rest past its bound: its bound"
        );
        watches.reach_deadline(watch);
        let rest = bound + SETTLE;
        assert_eq!(filed(&watches), (vec![(rest, watch)], vec![]), "its bound reached: its rest");
        read(&mut watches);
        assert_eq!(filed(&watches), (vec![], vec![]), "a read past its bound: nothing");
        watches.drain_burst(watch);
        assert_eq!(filed(&watches), (vec![], vec![watch]), "a drain past its bound: nothing");
        watches.start_burst(watch, born());
        assert_eq!(filed(&watches), (vec![(t0, watch)], vec![]), "a restart: its rest");
        read(&mut watches);
        watches.drain_burst(watch);
        watches.fire_burst(watch, run(1, 1), &StableReason::Natural);
        assert_eq!(filed(&watches), (vec![], vec![]), "a fire takes it out of both");
        assert!(watches.finish_burst(watch), "a burst ends past its fire");
        watches.start_burst(watch, born());
        read(&mut watches);
        watches.drain_burst(watch);
        assert!(watches.finish_burst(watch), "and before it");
        assert_eq!(filed(&watches), (vec![], vec![]), "an end takes it out of both");
        watches.start_burst(watch, born());
        read(&mut watches);
        watches.drain_burst(watch);
        let lost = watches.lose_anchor(watch).expect("it held its anchor");
        assert!(lost.burst().is_some(), "its burst handed back with it");
        assert_eq!(filed(&watches), (vec![], vec![]), "a loss takes it out of both");
        let _ = watches.get_mut(watch).expect("filed").hold_anchor(ResourceKind::Dir);
        watches.start_burst(watch, born());
        read(&mut watches);
        watches.drain_burst(watch);
        watches.remove(&mut tree, watch);
        assert_eq!(filed(&watches), (vec![], vec![]), "a removal takes it out of both");
    }

    /// A dynamic watch's rebind writes what it stamps, which each of its matches runs through it,
    /// and moves no other watch — an operator's, or another dynamic watch's match at one of its
    /// paths; what the dynamic watch reads its tree under, what its own walk is timed by and its
    /// enumeration stand, as does each match's history.
    #[test]
    fn a_dynamic_watchs_rebind_reaches_its_matches_and_nothing_beside() {
        let (mut tree, resource) = tree_with("srv");
        let [at_a, at_b] =
            ["a", "b"].map(|name| tree.ensure_child(resource, name).expect("a live /srv"));
        let mut watches = Watches::default();
        let disc = watches.insert(&mut tree, dynamic("disc", resource));
        let other = watches.insert(&mut tree, dynamic("other", resource));
        let a = watches.insert(&mut tree, minted(&watches, disc, at_a, "/srv/a"));
        let b = watches.insert(&mut tree, minted(&watches, disc, at_b, "/srv/b"));
        let other_a = watches.insert(&mut tree, minted(&watches, other, at_a, "/srv/a"));
        let op = watches.insert(&mut tree, declared("op", resource));
        let beside = [other_a, op];
        watches.get_mut(a).expect("filed").record_fired(NonZeroU32::MIN, Instant::now());
        watches.get_mut(disc).expect("filed").close_enumeration();

        let program = anchor_request("w", "/w").parameters.spawn.program().clone();
        let settle = SettleSpec { settle: SETTLE * 2, max_settle: MAX_SETTLE * 2 };
        let rebound = watches.get_mut(disc).expect("filed").rebind(&WatchParameters {
            settle,
            spawn: SpawnSpec::new(Arc::clone(&program), EffectScope::SubtreeRoot),
        });

        assert!(rebound, "the dynamic watch is rebound");
        // Read as the engine reads it: a match's, through its dynamic watch.
        let runs = |watch| {
            let Some(Reaction::Spawn { origin, .. }) = watches.get(watch).map(Watch::reaction)
            else {
                panic!("{watch:?} is filed and runs a program");
            };
            Arc::ptr_eq(watches.parameters(origin).spawn.program(), &program)
        };
        assert!(runs(a) && runs(b), "each match runs the new program");
        assert_eq!(
            [a, b].map(|watch| watches.get(watch).map(|filed| watches.settle_spec(filed))),
            [Some(settle); 2],
            "and the new settle and ceiling",
        );
        assert!(!beside.into_iter().any(runs), "no other watch moves");
        let dynamic = watches.get(disc).expect("filed");
        assert_eq!(
            watches.settle_spec(dynamic),
            DISCOVERY_SETTLE,
            "its own walk is timed as a walk"
        );
        let request = discovery_request("disc", "/srv/*");
        assert!(dynamic.sits_as(&request), "what it reads its tree under and stamps stands");
        let Reaction::Mint { state, .. } = dynamic.reaction() else {
            panic!("a dynamic watch mints");
        };
        assert_eq!(state.miss(), MintEntry::Appeared, "its enumeration stands");
        let Some(Reaction::Spawn { origin: WatchOrigin::Minted { .. }, state }) =
            watches.get(a).map(Watch::reaction)
        else {
            panic!("a match runs through its dynamic watch");
        };
        assert_eq!(state.history().fire_count, 1, "a match's history stands");
    }
}
