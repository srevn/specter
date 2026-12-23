//! A watch's turn: what a step lends the watch it reaches, the one loan that lends it, and the turns
//! lent to one act alone, for what names its watch by a number.

use crate::Engine;
use crate::claim::{claim_watch, reask_watch, release_watch};
use crate::counter::MonotonicCounter;
use crate::graft::release_view;
use crate::probe::ProbeOp;
use crate::step::Step;
use crate::tree::{ClaimKey, Tree};
use crate::watch::{
    DescentFinding, EntryNote, HeldAnchor, NoteOrigin, PathScope, Reach, Seat, Walk, Watch,
    WatchOrigin, WatchState,
};
use specter_core::{
    ClassSet, Diagnostic, EntryPath, NonEmptyPathSet, ProbeCorrelation, ProbeRead, ProbeRequest,
    ProofObligation, ResourceId, ResourceKind, SettleSpec, SubtreeWalk, WatchId, WatchRef,
    listing_at,
};
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

/// What a step lends the watch whose turn it is, beside its state: what of the watch no turn moves,
/// and what the watch may read and ask of the step.
///
/// Its parts are this file's own, and each verb speaks under the turn's own number: an act names no
/// claim, no read and no line but its own watch's.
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

    /// The slots, to be read: a claim of the watch is moved by the verbs below.
    #[must_use]
    pub(super) const fn tree(&self) -> &Tree {
        self.tree
    }

    /// The watch claims `resource`'s watch with `mask`, in the role `key` names ([`claim_watch`]).
    pub(super) fn claim(
        &mut self, resource: ResourceId, key: fn(WatchId) -> ClaimKey, mask: ClassSet,
    ) {
        claim_watch(self.tree, resource, key(self.id), mask, self.step);
    }

    /// The watch lets go of `resource`'s watch, in the role `key` names ([`release_watch`]).
    pub(super) fn release(&mut self, resource: ResourceId, key: fn(WatchId) -> ClaimKey) {
        release_watch(self.tree, resource, key(self.id), self.step);
    }

    /// The watch lets go of each claim it holds under the view of `held` ([`release_view`]).
    pub(super) fn release_view(&mut self, held: &HeldAnchor) {
        release_view(held, self.id, self.seat.anchor, self.tree, self.step);
    }

    /// The watch's anchor is asked for again, by no claim ([`reask_watch`]).
    pub(super) fn reask_anchor(&mut self) {
        reask_watch(self.tree, self.seat.anchor, self.step);
    }

    /// Whether the step owes the sensor a word of `resource`, whoever asked: its answer is to come.
    #[must_use]
    pub(super) fn is_ask_out(&self, resource: ResourceId) -> bool {
        self.step.asks.contains_key(&resource)
    }

    /// The path of `resource`, a directory of the watch's path or an entry of its view, which its
    /// anchor's slot or its claim there holds live. `None` where the Tree lost it, the engine's own
    /// fault, loud in a debug build at the reader: what was to be said of it goes unsaid.
    #[track_caller]
    #[must_use]
    pub(super) fn path_of(&self, resource: ResourceId) -> Option<Arc<Path>> {
        let path = self.tree.path_of(resource);
        debug_assert!(path.is_some(), "path_of: {resource:?} is gone (watch = {:?})", self.id);
        path
    }

    /// The watch, which holds no anchor, looks down its path again once no ask is left
    /// ([`Step::descents`]).
    pub(super) fn look_again(&mut self) {
        self.step.descents.insert(self.id);
    }

    /// The hold the watch has of its anchor is in doubt: it looks down its path once no ask is left,
    /// to say whether it still does ([`Step::doubts`]).
    pub(super) fn doubt_hold(&mut self) {
        self.step.doubts.insert(self.id);
    }

    /// What a read takes of the watch's view because no kernel watch speaks for it
    /// ([`Seat::unwatched_entries`]).
    #[must_use]
    pub(super) fn unwatched(&self) -> PathScope {
        self.seat.unwatched_entries(self.id, self.tree).into_scope()
    }

    /// A walk of what the watch holds of its anchor, `held`, is minted and asked of the prober, to
    /// read `obligation` afresh at `root`: a file anchor's `lstat`, or a walk over the view's listing
    /// at its root. Handed back for the phase that waits for it, by the number its answer echoes.
    #[must_use = "a walk no phase waits for is answered for nothing"]
    pub(super) fn send_walk(
        &mut self, held: &HeldAnchor, root: EntryPath, obligation: ProofObligation,
    ) -> Walk {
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
                        prior: held
                            .view_dir()
                            .and_then(|view| listing_at(view, walk.root.segments()))
                            .cloned(),
                        obligation,
                    }),
                },
            },
        });
        walk
    }

    /// The walk the watch has in flight is let go: no answer of it is to come.
    pub(super) fn cancel_walk(&mut self) {
        self.step.push_probe_op(ProbeOp::Cancel { owner: self.id });
    }
}

/// A turn lent to one act, or one edge, of what a watch holds of its anchor, for a function outside
/// this module that names the watch by its number. A number the registry lacks, and a watch that
/// holds no anchor, are that function's breach: loud in a debug build at its call, and nothing moves.
impl Engine {
    /// An edge is handed the step's instant and what the watch's bursts are timed by: a turn's verbs
    /// are this module's own.
    #[track_caller]
    pub(crate) fn write_burst<R>(
        &mut self, id: WatchId, step: &mut Step,
        write: impl FnOnce(&mut HeldAnchor, Instant, SettleSpec) -> R,
    ) -> Option<R> {
        self.lend_held(id, step, |held, turn| write(held, turn.now(), turn.spec()))
    }

    #[track_caller]
    pub(crate) fn note(
        &mut self, id: WatchId, note: &EntryNote, origin: NoteOrigin, step: &mut Step,
    ) {
        self.lend_held(id, step, |held, turn| held.note(note, origin, turn));
    }

    #[track_caller]
    pub(crate) fn send_read(&mut self, id: WatchId, reach: Reach, step: &mut Step) {
        self.lend_held(id, step, |held, turn| held.send_read(reach, turn));
    }

    #[track_caller]
    pub(crate) fn name_unread(
        &mut self, id: WatchId, unread: Option<&NonEmptyPathSet>, step: &mut Step,
    ) {
        self.lend_held(id, step, |held, turn| held.name_unread(unread, turn));
    }

    #[track_caller]
    pub(crate) fn end_burst(&mut self, id: WatchId, step: &mut Step) {
        self.write_burst(id, step, HeldAnchor::end_burst);
    }

    #[track_caller]
    pub(crate) fn abandon_burst(&mut self, id: WatchId, step: &mut Step) {
        self.write_burst(id, step, HeldAnchor::abandon_burst);
    }

    #[track_caller]
    fn lend_held<R>(
        &mut self, id: WatchId, step: &mut Step,
        write: impl FnOnce(&mut HeldAnchor, &mut Turn<'_>) -> R,
    ) -> Option<R> {
        let written = self
            .lend(id, step, |state, turn| state.held_mut().map(|held| write(held, turn)))
            .flatten();
        debug_assert!(written.is_some(), "no anchor held to lend (watch = {id:?})");
        written
    }
}

/// The same of an anchor's loss, an act of the state whole, for it takes what is held out of it.
/// Nothing of a number the registry lacks.
impl Engine {
    pub(crate) fn lose_anchor(&mut self, id: WatchId, finding: DescentFinding, step: &mut Step) {
        self.lend(id, step, |state, turn| state.lose_anchor(finding, turn));
    }
}
