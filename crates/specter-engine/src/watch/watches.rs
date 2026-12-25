//! The registry: every watch, founded as it is filed, under its number, found by its name, a match
//! under its dynamic watch, a burst by when it is due and a draining one among those that drain;
//! the loan of a watch, which files it by the burst it then holds; and the runs kept past their
//! watches.
//!
//! A watch's slot records it ([`Tree::anchored`]) from its filing, and goes on recording its number
//! for a run kept past it until that run ends ([`OrphanRun`]). The registry alone writes the record
//! — [`Watches::insert`], [`Watches::remove`] and [`Watches::note_orphan_completion`] — and
//! [`Watches::anchored_at`] is its one reader.

use crate::tree::Tree;
use crate::watch::state::{AwaitVerdict, DISCOVERY_SETTLE, HeldAnchor, Reaction, Run, RunEnd};
use crate::watch::{Watch, WatchOrigin};
use slotmap::SlotMap;
use specter_core::{
    CorrelationId, EffectOutcome, MintEntry, ResourceId, ResourceKind, SettleSpec, StateLabel,
    WatchId, WatchParameters, WatchRef, WatchRequest,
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
/// dynamic watch ([`WatchOrigin::minted_by`]), each keyed on what no edge writes after
/// [`Self::insert`], so `insert` and [`Self::remove`] are the only writers of each; and the bursts
/// that are due and the watches whose burst drains, each filed as its watch is lent ([`Self::lend`]),
/// and taken out by `remove`.
///
/// - `by_name` resolves a name to its number, a match's among them: the config validator reserves
///   the `@` byte, so a `[[watch]].name` never carries one and a match's `<template_name>@<path>`
///   always does — the two populations are disjoint by construction, and their union is unique.
///   Readers that tell them apart read [`WatchOrigin::minted_by`], as [`Self::requested`] and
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
    /// The bursts that are due, each at its instant ([`HeldAnchor::due`]) and then by its watch's
    /// number: the order [`crate::Engine::on_due`] takes them in.
    due: BTreeSet<(Instant, WatchId)>,
    /// The watches whose burst drains ([`HeldAnchor::is_draining`]), in their numbers' order, as
    /// [`Self::iter`] yields them: the sweep rests them in the order a scan of every watch would.
    draining: BTreeSet<WatchId>,
    /// The runs kept past their watches, each under its watch's number, which its anchor's slot lists
    /// until the run ends: the slot stands for the hold to climb from.
    orphan_runs: BTreeMap<WatchId, OrphanRun>,
}

impl Watches {
    /// The watch `request` asks for ([`Watch::requested`]) is founded and filed ([`Self::insert`]):
    /// at the slot of its target's path, a pattern's prefix, each slot on the way made where the
    /// Tree holds none. Hands back the watch, for its line, beside its number.
    ///
    /// No path is refused: the target's is one the Tree holds, by its type
    /// ([`specter_core::AttachPath`]).
    pub(crate) fn attach(&mut self, tree: &mut Tree, request: &WatchRequest) -> (WatchId, &Watch) {
        let anchor = tree.ensure_path(request.target.path());
        let id = self.insert(tree, Watch::requested(anchor, request));
        (id, &self.by_number[id])
    }

    /// The match the dynamic watch `template` mints at `terminus`, entering its set as `entry`
    /// ([`Watch::minted`]), is founded on that slot's path and filed ([`Self::insert`]). Hands back
    /// the match, for its line, beside its number; `None`, and nothing founded, where the registry
    /// holds no dynamic watch under the number, or the Tree no such slot.
    pub(crate) fn mint(
        &mut self, tree: &mut Tree, template: WatchId, terminus: ResourceId, entry: MintEntry,
    ) -> Option<(WatchId, &Watch)> {
        let path = tree.path_of(terminus)?;
        let minted = Watch::minted(template, self.get(template)?, terminus, path, entry)?;
        let id = self.insert(tree, minted);
        Some((id, &self.by_number[id]))
    }

    /// File `watch` under the number it mints, by its name and, a match, under its dynamic watch,
    /// which the registry holds, and on its anchor's slot ([`Tree::attach_watch`]), beside every
    /// watch already anchored there. It holds no burst, loud in a debug build where it does: a burst
    /// is born through [`Self::lend`], which files the watch by it.
    ///
    /// Panics where its anchor is no live slot of `tree`.
    fn insert(&mut self, tree: &mut Tree, watch: Watch) -> WatchId {
        let id = self.by_number.insert(watch);
        let watch = &self.by_number[id];
        debug_assert!(
            watch.state.held().and_then(HeldAnchor::burst).is_none(),
            "a watch filed in a burst: {:?}",
            watch.seat.name,
        );
        debug_assert!(
            !self.by_name.contains_key(&watch.seat.name),
            "a duplicate name escaped its filing: {:?}",
            watch.seat.name,
        );
        self.by_name.insert(Arc::clone(&watch.seat.name), id);
        if let Some(template) = watch.origin.minted_by() {
            // Both facts a match's read stands on ([`Self::parameters`]): its dynamic watch is held,
            // and is one, so a request's.
            debug_assert!(
                self.by_number
                    .get(template)
                    .is_some_and(|dynamic| matches!(dynamic.state.reaction, Reaction::Mint { .. })),
                "a match of no dynamic watch the registry holds (template = {template:?})",
            );
            let shadowed = self.minted.entry(template).or_default().insert(watch.seat.anchor, id);
            debug_assert!(
                shadowed.is_none(),
                "a second match of one dynamic watch at a slot (template = {template:?})",
            );
        }
        tree.attach_watch(watch.seat.anchor, id);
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
    /// The caller cancels its read and lets go of its claims first: a claim under a number the
    /// registry lacks is a kernel watch nothing lets go.
    pub(crate) fn remove(&mut self, tree: &mut Tree, id: WatchId) {
        if self.minted.contains_key(&id) {
            debug_assert!(false, "a dynamic watch leaves after its matches (watch = {id:?})");
            return;
        }
        let Some(watch) = self.by_number.remove(id) else {
            return;
        };
        if let Some(at) = watch.state.held().and_then(HeldAnchor::due) {
            self.due.remove(&(at, id));
        }
        self.draining.remove(&id);
        if self.by_name.get(&watch.seat.name) == Some(&id) {
            self.by_name.remove(&watch.seat.name);
        }
        if let Some(template) = watch.origin.minted_by()
            && let Entry::Occupied(mut minted) = self.minted.entry(template)
        {
            if minted.get().get(&watch.seat.anchor) == Some(&id) {
                minted.get_mut().remove(&watch.seat.anchor);
            }
            if minted.get().is_empty() {
                minted.remove();
            }
        }
        let anchor = watch.seat.anchor;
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

    /// Lend `id`'s watch to `write`, with what its bursts are timed by ([`Self::settle_spec`]), and
    /// file it by the burst it then holds, so none it was in stays filed; hands back what `write`
    /// does. `None` for a number the registry lacks. A step's one loan of a watch is its turn's,
    /// over this one ([`crate::Engine::lend`]).
    pub(super) fn lend<R>(
        &mut self, id: WatchId, write: impl FnOnce(&mut Watch, SettleSpec) -> R,
    ) -> Option<R> {
        // Read before the watch is lent: a match's is its dynamic watch's.
        let spec = self.settle_spec(self.by_number.get(id)?);
        let watch = self.by_number.get_mut(id)?;
        // Filed by its instant: what the burst was due at before the write keys what it leaves.
        let prior = watch.state.held().and_then(HeldAnchor::due);
        let written = write(watch, spec);
        let due = watch.state.held().and_then(HeldAnchor::due);
        if due != prior {
            if let Some(at) = prior {
                self.due.remove(&(at, id));
            }
            if let Some(at) = due {
                self.due.insert((at, id));
            }
        }
        if watch.state.held().is_some_and(HeldAnchor::is_draining) {
            self.draining.insert(id);
        } else {
            self.draining.remove(&id);
        }
        Some(written)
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
            .filter(|(_, watch)| watch.origin.minted_by().is_none())
    }

    /// The watch a request made under `name`; `None` where none holds it, or a match does.
    #[must_use]
    pub(crate) fn find_requested(&self, name: &str) -> Option<WatchId> {
        let id = self.find_by_name(name)?;
        let watch = self.by_number.get(id).expect("by_name and by_number move in step");
        watch.origin.minted_by().is_none().then_some(id)
    }

    /// The number of the watch named `name`, a match among them; `None` where no watch holds it.
    #[must_use]
    pub(super) fn find_by_name(&self, name: &str) -> Option<WatchId> {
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
            .is_some_and(|watch| matches!(watch.state.reaction, Reaction::Spawn(_)))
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

    /// The parameters `watch` runs, or, a dynamic watch's, its matches run: its own, or, a match's,
    /// its dynamic watch's own. That one is held from the match's filing to its removal
    /// ([`Self::insert`], [`Self::remove`]), and is a request's, no match minting any
    /// ([`Watch::minted`]): so the read through it is one deep, and cannot miss.
    #[must_use]
    pub(crate) fn parameters<'a>(&'a self, watch: &'a Watch) -> &'a WatchParameters {
        match &watch.origin {
            WatchOrigin::Declared(parameters) => parameters,
            WatchOrigin::Minted { template } => {
                let Some(WatchOrigin::Declared(parameters)) =
                    self.by_number.get(*template).map(|dynamic| &dynamic.origin)
                else {
                    unreachable!(
                        "a match's dynamic watch is held, and a request's (template = {template:?})"
                    );
                };
                parameters
            }
        }
    }

    /// What `watch`'s bursts are timed by: the settle of the parameters it runs
    /// ([`Self::parameters`]), or, a dynamic watch's, its walk's ([`DISCOVERY_SETTLE`]). Read where
    /// an instant or a window is written, so an edit moves the next one and leaves one written as
    /// it is.
    #[must_use]
    pub(super) fn settle_spec(&self, watch: &Watch) -> SettleSpec {
        // The kind first: a dynamic watch has parameters too, its matches' to run.
        match watch.state.reaction {
            Reaction::Mint { .. } => DISCOVERY_SETTLE,
            Reaction::Spawn(_) => self.parameters(watch).settle,
        }
    }

    /// An edit has `id`, a watch a request made, run `parameters`, or, a dynamic watch, each of its
    /// matches, which reads them through it ([`Self::parameters`]). Hands back the watch, for its
    /// line; `None` where they are its own already, and for a number the registry lacks.
    ///
    /// Nothing else of it moves: neither its seat, so each match a dynamic watch holds reads its
    /// tree as it did, nor its state, so what its runs left stands through a swap of its program,
    /// and so does what a dynamic watch has read: a match that appears after the edit is still an
    /// appearance.
    #[must_use]
    pub(crate) fn rebind(&mut self, id: WatchId, parameters: &WatchParameters) -> Option<&Watch> {
        let watch = self.by_number.get_mut(id)?;
        watch.origin.rebind(parameters).then_some(&*watch)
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
    pub(super) fn active_count(&self) -> usize {
        self.iter()
            .filter(|(_, watch)| {
                !matches!(watch.state.anchor.label(), StateLabel::Idle | StateLabel::Parked)
            })
            .count()
            + self.orphan_runs.len()
    }
}

#[cfg(test)]
mod tests {
    use super::{OrphanVerdict, Watches};
    use crate::testkit::{MAX_SETTLE, SETTLE, anchor_request, discovery_request};
    use crate::tree::Tree;
    use crate::watch::state::{
        AnchorState, AwaitVerdict, DISCOVERY_SETTLE, DescentFinding, DescentState, EntryNote,
        FireHistory, HeldAnchor, MintNarration, NoteOrigin, Reach, Reaction, Run, RunEnd,
    };
    use crate::watch::tests::{reason, run, walk};
    use crate::watch::{Watch, WatchOrigin, WatchState};
    use specter_core::{
        CorrelationId, DescentWitness, EffectOutcome, EffectScope, Failures, MintEntry, ResourceId,
        ResourceKind, SettleSpec, SpawnSpec, Termination, WatchId, WatchParameters,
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

    /// [`declared`]'s watch, at rest holding its anchor as `kind`, none of it read.
    fn at_rest(name: &str, resource: ResourceId, kind: ResourceKind) -> Watch {
        let (watch, anchor) = (declared(name, resource), AnchorState::Held(HeldAnchor::new(kind)));
        Watch { state: WatchState { anchor, ..watch.state }, ..watch }
    }

    /// The dynamic watch `name` at `resource`, as it is founded.
    fn dynamic(name: &str, resource: ResourceId) -> Watch {
        Watch::requested(resource, &discovery_request(name, "/srv/*"))
    }

    /// The match the dynamic watch `template`, which `watches` holds, mints at `resource`, the slot
    /// of `path`.
    fn minted(watches: &Watches, template: WatchId, resource: ResourceId, path: &str) -> Watch {
        let dynamic = watches.get(template).expect("a filed dynamic watch");
        let path = Arc::from(Path::new(path));
        Watch::minted(template, dynamic, resource, path, MintEntry::Enumerated)
            .expect("a dynamic watch mints")
    }

    /// What `watch` holds of its anchor, written by `write` as a turn writes it ([`Watches::lend`]).
    fn write_burst<R>(
        watches: &mut Watches, watch: WatchId, write: impl FnOnce(&mut HeldAnchor, SettleSpec) -> R,
    ) -> R {
        let written = watches.lend(watch, |watch, spec| {
            write(watch.state.held_mut().expect("it holds its anchor"), spec)
        });
        written.expect("filed")
    }

    /// `watch` is on the side `anchor` says of its anchor, written as a turn writes it
    /// ([`Watches::lend`]).
    fn write_anchor(watches: &mut Watches, watch: WatchId, anchor: AnchorState) {
        watches.lend(watch, |watch, _| watch.state.anchor = anchor).expect("filed");
    }

    /// A watch without its anchor, resting on `finding`.
    fn resting(finding: DescentFinding) -> AnchorState {
        let mut descent = DescentState::new(DescentWitness::Unobserved);
        assert!(descent.wait_on(finding), "a first rest is news");
        AnchorState::Pending(descent)
    }

    /// A burst is born of `watch`, which asks nothing for quiet, at `now`: it rests until its birth.
    fn start(watches: &mut Watches, watch: WatchId, now: Instant) {
        write_burst(watches, watch, |held, spec| held.renew_burst(None, now, spec));
    }

    /// `watch`, which holds its anchor, awaits `run`, which a quiet tree started.
    fn fire(watches: &mut Watches, watch: WatchId, run: Run) {
        start(watches, watch, Instant::now());
        write_burst(watches, watch, |held, _| held.fire_burst(run, &reason(None)));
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
        let watch = watches.insert(&mut tree, at_rest("w", resource, ResourceKind::File));
        fire(&mut watches, watch, run(1, 1));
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
        let watch = watches.insert(&mut tree, at_rest("w", resource, ResourceKind::Dir));
        fire(&mut watches, watch, run(5, 2));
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

        for (anchor, count, reads) in [
            (resting(DescentFinding::Absent(resource)), 1, "one waiting for a name reads pending"),
            (
                resting(DescentFinding::Refused(resource)),
                0,
                "one resting on a refusal reads parked",
            ),
            (AnchorState::Held(HeldAnchor::new(ResourceKind::Dir)), 0, "one at rest is excluded"),
        ] {
            write_anchor(&mut watches, watch, anchor);
            assert_eq!(watches.active_count(), count, "{reads}");
        }

        start(&mut watches, watch, Instant::now());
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

    /// What is due and the watches that drain follow what a burst is written to, whichever edge
    /// writes it. A burst before its fire is due at its rest or at its bound, whichever falls first,
    /// at its rest alone once its bound is reached, and at nothing where it then rests for nothing;
    /// a drain files it as draining, and a rest, a read, a restart, a fire, an end, the anchor's
    /// loss and the watch's removal each take it out.
    #[test]
    fn what_is_due_and_the_watches_that_drain_follow_the_edges_that_write_a_burst() {
        let (mut tree, resource) = tree_with("a");
        let mut watches = Watches::default();
        let watch = watches.insert(&mut tree, at_rest("w", resource, ResourceKind::Dir));
        let t0 = Instant::now();
        let bound = t0 + MAX_SETTLE;
        let filed = |watches: &Watches| {
            let due: Vec<_> = watches.due().iter().copied().collect();
            (due, watches.draining().map(|(id, _)| id).collect::<Vec<_>>())
        };
        let read = |held: &mut HeldAnchor, _| held.wait_for_read(Reach::Close, walk(t0));
        // A closing read's answer concluded, and its run is held back.
        let drain = |held: &mut HeldAnchor, spec| {
            read(held, spec);
            held.drain_burst();
        };

        start(&mut watches, watch, t0);
        assert_eq!(filed(&watches), (vec![(t0, watch)], vec![]), "a start: its rest");
        write_burst(&mut watches, watch, read);
        assert_eq!(filed(&watches), (vec![(bound, watch)], vec![]), "a read: its bound");
        write_burst(&mut watches, watch, drain);
        assert_eq!(filed(&watches), (vec![(bound, watch)], vec![watch]), "a drain: its bound");
        write_burst(&mut watches, watch, read);
        assert_eq!(filed(&watches), (vec![(bound, watch)], vec![]), "a read takes it out");
        write_burst(&mut watches, watch, drain);
        // Asked for quiet at its bound: it rests again, for a close past it.
        let note = EntryNote::File(Arc::from(Path::new("/w/f")));
        write_burst(&mut watches, watch, |held, spec| {
            held.take_note(&note, NoteOrigin::Event, bound, spec);
        });
        assert_eq!(
            filed(&watches),
            (vec![(bound, watch)], vec![]),
            "a rest past its bound: its bound"
        );
        let taken = write_burst(&mut watches, watch, HeldAnchor::take_due);
        assert_eq!(taken, Some(Reach::Close), "the closing read, its bound taken");
        let rest = bound + SETTLE;
        assert_eq!(filed(&watches), (vec![(rest, watch)], vec![]), "its bound reached: its rest");
        write_burst(&mut watches, watch, read);
        assert_eq!(filed(&watches), (vec![], vec![]), "a read past its bound: nothing");
        write_burst(&mut watches, watch, drain);
        assert_eq!(filed(&watches), (vec![], vec![watch]), "a drain past its bound: nothing");
        write_burst(&mut watches, watch, |held, spec| held.end_burst(t0, spec));
        assert_eq!(filed(&watches), (vec![(t0 + SETTLE, watch)], vec![]), "a restart: its rest");
        write_burst(&mut watches, watch, drain);
        write_burst(&mut watches, watch, |held, _| held.fire_burst(run(1, 1), &reason(None)));
        assert_eq!(filed(&watches), (vec![], vec![]), "a fire takes it out of both");
        // The run's one command ends, and with it the run.
        let ended = write_burst(&mut watches, watch, |held, _| {
            let correlation = CorrelationId::from(1);
            held.note_effect_completion(correlation, EffectOutcome::Ok, Path::new("/w"))
        });
        assert!(matches!(ended, AwaitVerdict::Ended(_)), "{ended:?}");
        start(&mut watches, watch, t0);
        write_burst(&mut watches, watch, drain);
        write_burst(&mut watches, watch, |held, spec| held.abandon_burst(t0, spec));
        assert_eq!(filed(&watches), (vec![], vec![]), "an end takes it out of both");
        start(&mut watches, watch, t0);
        write_burst(&mut watches, watch, drain);
        assert_eq!(filed(&watches), (vec![(bound, watch)], vec![watch]), "premise: in both");
        write_anchor(&mut watches, watch, resting(DescentFinding::Absent(resource)));
        assert_eq!(filed(&watches), (vec![], vec![]), "a loss takes it out of both");
        write_anchor(&mut watches, watch, AnchorState::Held(HeldAnchor::new(ResourceKind::Dir)));
        start(&mut watches, watch, t0);
        write_burst(&mut watches, watch, drain);
        watches.remove(&mut tree, watch);
        assert_eq!(filed(&watches), (vec![], vec![]), "a removal takes it out of both");
    }

    /// What `watch`, one that runs, keeps of its runs.
    fn history(watch: &Watch) -> &FireHistory {
        let Reaction::Spawn(state) = &watch.state.reaction else {
            panic!("a watch that runs");
        };
        state.history()
    }

    /// `watch`, one that runs, ran `count` Effects at `now`.
    fn record_fired(watches: &mut Watches, watch: WatchId, count: NonZeroU32, now: Instant) {
        watches.lend(watch, |watch, _| match &mut watch.state.reaction {
            Reaction::Spawn(state) => state.record_fired(count, now),
            Reaction::Mint { .. } => panic!("a watch that runs"),
        });
    }

    /// A rebind replaces the parameters and keeps what the watch's runs left: a program swap changes
    /// *what runs*, not what ran.
    #[test]
    fn rebind_replaces_the_parameters_and_preserves_the_run_history() {
        let mut tree = Tree::default();
        let resource = tree.ensure_root();
        let mut watches = Watches::default();
        let watch = watches.insert(&mut tree, declared("w", resource));
        let fired_at = Instant::now();
        record_fired(&mut watches, watch, NonZeroU32::new(7).expect("seven"), fired_at);

        let program = anchor_request("w", "/w").parameters.spawn.program().clone();
        let settle = SettleSpec { settle: SETTLE * 2, max_settle: MAX_SETTLE * 2 };
        let spawn = SpawnSpec::new(Arc::clone(&program), EffectScope::PerStableFile);
        let rebound = watches
            .rebind(watch, &WatchParameters { settle, spawn })
            .expect("the parameters moved");

        assert_eq!(history(rebound).last_fired_at, Some(fired_at), "last_fired_at preserved");
        assert_eq!(history(rebound).fire_count, 7, "fire_count preserved across rebind");
        assert_eq!(&*rebound.seat.name, "w", "name preserved");
        let WatchOrigin::Declared(parameters) = &rebound.origin else {
            panic!("the rebound watch runs its own parameters");
        };
        let spec = &parameters.spawn;
        assert_eq!(spec.scope(), EffectScope::PerStableFile, "scope replaced");
        assert_eq!(parameters.settle, settle, "settle and max_settle replaced");
        assert!(Arc::ptr_eq(spec.program(), &program), "program Arc replaced (no rewrap)");
        assert!(
            spec.needs_diff(),
            "needs_diff travels with the sealed spec — PerStableFile alone sets it true",
        );
    }

    /// A rebind to the parameters a watch runs moves nothing, its program lowered again equal by
    /// its ops.
    #[test]
    fn rebind_of_the_parameters_it_runs_moves_nothing() {
        let mut tree = Tree::default();
        let resource = tree.ensure_root();
        let mut watches = Watches::default();
        let watch = watches.insert(&mut tree, declared("w", resource));
        // A request's program is lowered anew each time, its `Arc` another.
        let lowered_again = anchor_request("w", "/w").parameters;
        assert!(watches.rebind(watch, &lowered_again).is_none(), "the parameters it runs");
    }

    /// A dynamic watch's rebind writes the parameters each of its matches runs, through it, and moves
    /// no other watch — an operator's, or another dynamic watch's match at one of its paths; what
    /// the dynamic watch reads its tree under, what its own walk is timed by and the lines it has
    /// made stand, as does each match's history.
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
        record_fired(&mut watches, a, NonZeroU32::MIN, Instant::now());
        // Whether `disc` makes a line it makes once: now, where it has not.
        let makes_its_line = |watches: &mut Watches| {
            watches.lend(disc, |watch, _| match &mut watch.state.reaction {
                Reaction::Mint { state, .. } => state.narrate_once(MintNarration::FanoutThreshold),
                Reaction::Spawn(_) => panic!("a dynamic watch mints"),
            })
        };
        assert_eq!(makes_its_line(&mut watches), Some(true));

        let program = anchor_request("w", "/w").parameters.spawn.program().clone();
        let settle = SettleSpec { settle: SETTLE * 2, max_settle: MAX_SETTLE * 2 };
        let spawn = SpawnSpec::new(Arc::clone(&program), EffectScope::SubtreeRoot);
        let rebound = watches.rebind(disc, &WatchParameters { settle, spawn });

        assert!(rebound.is_some(), "the dynamic watch is rebound");
        // Read as the engine reads it: a match's, through its dynamic watch.
        let runs = |watch| {
            let filed = watches.get(watch).expect("filed");
            Arc::ptr_eq(watches.parameters(filed).spawn.program(), &program)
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
        let filed = watches.get(a).expect("filed");
        assert_eq!(filed.origin.minted_by(), Some(disc), "a match runs through it still");
        assert_eq!(history(filed).fire_count, 1, "a match's history stands");
        assert_eq!(makes_its_line(&mut watches), Some(false), "a line it has made is made");
    }
}
