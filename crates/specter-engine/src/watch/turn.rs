//! A watch's turn: what a step lends the watch it reaches, and the one loan that lends it.

use crate::Engine;
use crate::counter::MonotonicCounter;
use crate::discovery::MatchSet;
use crate::step::{ProbeOp, Step};
use crate::tree::{ClaimKey, Tree};
use crate::watch::read::walk;
use crate::watch::state::{Baseline, HeldAnchor, PathScope, Walk};
use crate::watch::{Seat, Watch, WatchOrigin, WatchState};
use smallvec::SmallVec;
use specter_core::{
    ClassSet, Diagnostic, PriorDir, ProbeCorrelation, ProbeRead, ProbeRequest, ResourceId,
    ResourceKind, SettleSpec, SubtreeWalk, WatchId, WatchRef, listing_at,
};
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

/// What a step lends the watch whose turn it is, beside its state: what of the watch no turn moves,
/// and what the watch may read and ask of the step.
///
/// Its parts are this file's own, and each verb that claims, reads or says speaks under the turn's
/// own number: an act names no claim, no read and no line but its own watch's. A slot is no watch's
/// own: one is made for a claim to stand on, and goes where nothing holds it.
#[derive(Debug)]
pub(crate) struct Turn<'s> {
    id: WatchId,
    seat: &'s Seat,
    origin: &'s WatchOrigin,
    /// What the watch's bursts are timed by ([`crate::watch::Watches::settle_spec`]).
    spec: SettleSpec,
    tree: &'s mut Tree,
    correlations: &'s mut MonotonicCounter<ProbeCorrelation>,
    step: &'s mut Step,
}

impl Engine {
    /// `id`'s turn: its watch, found once and parted, its state lent to `write` beside all else it
    /// may read or ask ([`Turn`]); hands back what `write` does. As it ends the watch is filed by
    /// the burst it then holds ([`crate::watch::Watches::lend`]), and the step is told where the
    /// hold it had on those above it dropped, or passed to another kind ([`Step::hold_dropped`]).
    ///
    /// `None` for a number the registry lacks: one from outside the step may be stale, and any other
    /// is its caller's breach.
    pub(crate) fn lend<R>(
        &mut self, id: WatchId, step: &mut Step,
        write: impl FnOnce(&mut WatchState, &mut Turn<'_>) -> R,
    ) -> Option<R> {
        let Self { tree, watches, correlations, .. } = self;
        watches.lend(id, |Watch { seat, origin, state }, spec| {
            let held = state.holds_ancestors_as();
            let written =
                write(state, &mut Turn { id, seat, origin, spec, tree, correlations, step });
            step.hold_dropped |= held.is_some() && state.holds_ancestors_as() != held;
            written
        })
    }
}

impl<'s> Turn<'s> {
    #[must_use]
    pub(super) const fn id(&self) -> WatchId {
        self.id
    }

    /// The watch's seat, for as long as the step lends it: an act reads its path while it says a
    /// line.
    #[must_use]
    pub(super) const fn seat(&self) -> &'s Seat {
        self.seat
    }

    /// The instant the step is taken at.
    #[must_use]
    pub(super) const fn now(&self) -> Instant {
        self.step.now
    }

    /// What the watch's bursts are timed by.
    #[must_use]
    pub(super) const fn spec(&self) -> SettleSpec {
        self.spec
    }

    /// Who a line about the watch is about.
    #[must_use]
    pub(super) fn reference(&self) -> WatchRef {
        self.seat.reference(self.id, self.origin)
    }

    /// The step says `line`, after those it has said.
    pub(super) fn say(&mut self, line: Diagnostic) {
        self.step.say(line);
    }

    /// The slots, to be read: a claim of the watch is moved, and a slot made and reaped with it, by
    /// the verbs below.
    #[must_use]
    pub(super) const fn tree(&self) -> &Tree {
        self.tree
    }

    /// The watch claims `resource`'s watch with `mask`, in the role `key` names, in place of what
    /// it claimed there before. The sensor is owed a word of the slot, by that claim, where
    /// [`Tree::claim`] says so.
    pub(super) fn claim(
        &mut self, resource: ResourceId, key: fn(WatchId) -> ClaimKey, mask: ClassSet,
    ) {
        let claim = key(self.id);
        if self.tree.claim(resource, claim, mask) {
            self.step.ask(resource, Some(claim));
        }
    }

    /// The watch lets go of `resource`'s watch, in the role `key` names. The sensor is owed a word
    /// of the slot, by no claim, where [`Tree::release`] says so: the watch let go where no claim
    /// is left, or asked for again with the narrowed union. A claim that asked stays among those
    /// that did: who an answer is told to is read off the slot as it comes ([`Engine::tell`]). The
    /// slot stays: what else holds it is the Tree's to weigh ([`Tree::try_reap`]).
    pub(super) fn release(&mut self, resource: ResourceId, key: fn(WatchId) -> ClaimKey) {
        if self.tree.release(resource, key(self.id)) {
            self.step.ask(resource, None);
        }
    }

    /// The watch claims, with `mask`, the watch of the entry `names` lead to from its anchor. Its
    /// slot, and each on the way to it, is made here where the Tree holds none
    /// ([`Tree::ensure_descendant`]), and by no other act of a watch: so each stands by a claim, on
    /// it or below it.
    pub(super) fn claim_entry<'n>(
        &mut self, names: impl IntoIterator<Item = &'n str>, mask: ClassSet,
    ) {
        let resource = self.tree.ensure_descendant(self.seat.anchor, names);
        self.claim(resource, ClaimKey::Entry, mask);
    }

    /// The watch lets go of the entry at `resource`, and of its slot, which goes where nothing holds
    /// it any more; returns whether it did ([`Tree::try_reap`]).
    pub(super) fn release_entry(&mut self, resource: ResourceId) -> bool {
        self.release(resource, ClaimKey::Entry);
        self.tree.try_reap(resource)
    }

    /// `resource`'s watch is asked for again, by no claim, where [`Tree::reask`] says so.
    pub(super) fn reask(&mut self, resource: ResourceId) {
        if self.tree.reask(resource) {
            self.step.ask(resource, None);
        }
    }

    /// Whether the step owes the sensor a word of `resource`, whoever asked: its answer is to come.
    #[must_use]
    pub(super) fn is_ask_out(&self, resource: ResourceId) -> bool {
        self.step.asks.contains_key(&resource)
    }

    /// The path of `resource`, a slot of the watch's path or of an entry of its view, which its
    /// anchor's slot or its claim there holds live. `None` where the Tree lost it, the engine's own
    /// fault, loud in a debug build at the reader: what was to be said of it goes unsaid.
    #[track_caller]
    #[must_use]
    pub(super) fn path_of(&self, resource: ResourceId) -> Option<Arc<Path>> {
        let path = self.tree.path_of(resource);
        debug_assert!(path.is_some(), "path_of: {resource:?} is gone (watch = {:?})", self.id);
        path
    }

    /// The watch, which holds no anchor, looks down its path for it once no ask is left
    /// ([`Step::descents`]).
    pub(super) fn look_for_anchor(&mut self) {
        self.step.descents.insert(self.id);
    }

    /// The hold the watch has of its anchor is in doubt: it looks down its path once no ask is left,
    /// to say whether it still does ([`Step::doubts`]).
    pub(super) fn doubt_hold(&mut self) {
        self.step.doubts.insert(self.id);
    }

    /// The path of the watch, which holds its anchor, is in doubt: a read found the anchor's object
    /// gone from its name, nothing there or another. The path is asked for again
    /// ([`Self::reask_path`]), and the hold is in doubt ([`Self::doubt_hold`]).
    pub(super) fn doubt_path(&mut self) {
        self.reask_path();
        self.doubt_hold();
    }

    /// Each directory above the watch's anchor that a watch stands on or is anchored at is asked
    /// for again, for any may have left its name with no note told: answered before the look this
    /// one then takes, since a look is believed where the watch of the directory it stops in stood
    /// before it ([`crate::watch::path::Prefix::stand`]). Not this watch's stand alone: whoever is
    /// told by these asks that its anchor is another, or gone, stands on a directory of the same
    /// path.
    pub(super) fn reask_path(&mut self) {
        let on_a_path = |key: &ClaimKey| matches!(key, ClaimKey::Anchor(_) | ClaimKey::Prefix(_));
        let dirs: SmallVec<[ResourceId; 4]> = self
            .tree
            .ancestors(self.seat.anchor)
            .filter(|&dir| {
                self.tree.get(dir).is_some_and(|slot| slot.claims().keys().any(on_a_path))
            })
            .collect();
        for dir in dirs {
            self.reask(dir);
        }
    }

    /// What stood at `resource`, the watch's anchor or an entry of its view, is found gone, and took
    /// all below it along: each directory below it that another watch stands on is asked for again,
    /// for that watch hears of none above its stand. [`Self::reask_path`]'s twin, downward.
    ///
    /// An ask, so the disk answers: the name may hold another by now. And of what is found gone
    /// alone: a watch that leaves, or is refused, has found nothing of the names below, and an ask
    /// refused in its turn would take its stand from a watch that hears by it. Not of `resource`
    /// itself: an anchor's claims have just been told, and an ask at each answer that finds another
    /// directory there would keep the round going for as long as a writer replaces it
    /// ([`Engine::answer_watches`]).
    pub(super) fn reask_below(&mut self, resource: ResourceId) {
        let is_stand = |key: &ClaimKey| matches!(key, ClaimKey::Prefix(_));
        let dirs: SmallVec<[ResourceId; 4]> = self
            .tree
            .descendants(resource)
            .filter(|&dir| {
                self.tree.get(dir).is_some_and(|slot| slot.claims().keys().any(is_stand))
            })
            .collect();
        for dir in dirs {
            self.reask(dir);
        }
    }

    /// What a read takes of the watch's view because no kernel watch speaks for it
    /// ([`Seat::unwatched_entries`]).
    #[must_use]
    pub(super) fn unwatched(&self) -> PathScope {
        self.seat.unwatched_entries(self.id, self.tree).into_scope()
    }

    /// What the view of a dynamic watch says of its pattern, `held` being what it holds of its
    /// anchor: each match entering by what `baseline`, the watch's, holds of the way to it
    /// ([`MatchSet::resolve`]). So it is asked before the baseline is moved to that view
    /// ([`Baseline::note_view`]).
    #[must_use]
    pub(super) fn resolve_matches(&self, held: &HeldAnchor, baseline: &Baseline) -> MatchSet {
        let (chain, entry) = (self.seat.scan_config.match_chain(), baseline.mint_entry());
        debug_assert!(chain.is_some(), "a dynamic watch walks a chain (watch = {:?})", self.id);
        match held.view_dir().zip(chain) {
            Some((listing, chain)) => MatchSet::resolve(
                self.tree,
                self.seat.anchor,
                listing,
                PriorDir::root(baseline.dir(), listing.root_metadata().fs_id()),
                entry,
                chain.terminus_depth(),
            ),
            None => MatchSet::from_file(Arc::clone(&self.seat.path), entry),
        }
    }

    /// A walk of what the watch holds of its anchor, `held`, is minted and asked of the prober, to
    /// read `read`: a file anchor's `lstat`, or a walk over the view's listing at its root
    /// ([`walk`]). Handed back for the phase that waits for it, by the number its answer echoes;
    /// `None`, and nothing asked, where `read` holds nothing.
    #[must_use = "a walk no phase waits for is answered for nothing"]
    pub(super) fn send_walk(&mut self, held: &HeldAnchor, read: PathScope) -> Option<Walk> {
        let view = held.view_dir();
        let (root, obligation) = walk(view, &self.seat.path, read)?;
        let prior = view.and_then(|view| listing_at(view, root.segments())).cloned();
        let walk = Walk { correlation: self.correlations.next(), root, sent: self.step.now };
        self.step.push_probe_op(ProbeOp::Probe {
            request: ProbeRequest {
                owner: self.id,
                correlation: walk.correlation,
                anchor_path: Arc::clone(&self.seat.path),
                read: match held.kind() {
                    ResourceKind::File => ProbeRead::AnchorFile,
                    ResourceKind::Dir => ProbeRead::Subtree(SubtreeWalk {
                        root: walk.root.clone(),
                        scan_config: Arc::clone(&self.seat.scan_config),
                        prior,
                        obligation,
                    }),
                },
            },
        });
        Some(walk)
    }

    /// The walk the watch has in flight is let go: no answer of it is to come.
    pub(super) fn cancel_walk(&mut self) {
        self.step.push_probe_op(ProbeOp::Cancel { owner: self.id });
    }
}
