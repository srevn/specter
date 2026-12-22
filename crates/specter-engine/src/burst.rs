//! A burst's transitions, each gated, read and emitted here and written by the held anchor's edge
//! for it; and the rule a walk's root is chosen by.

use crate::Engine;
use crate::model::{
    ClaimKey, EntryNote, HeldAnchor, NoteOrigin, PathScope, ProbeSlot, Reach, Run, StableReason,
    Watch,
};
use crate::output::StepOutput;
use smallvec::SmallVec;
use specter_core::{
    BurstHelper, ClassSet, Diagnostic, DirSnapshot, EntryPath, NonEmptyPathSet, ProofObligation,
    WatchId, WatchStateDiscriminant, WindowOrigin,
};
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

/// What a watch's view holds that no kernel watch speaks for ([`Engine::unwatched_entries`]): the
/// classes no kernel watch speaks for at any entry, and the entries whose own watch the Tree holds
/// unbound.
#[derive(Debug)]
pub(crate) struct UnwatchedEntries<I> {
    /// The classes of the shape's proof the mask leaves unannounced ([`Watch::unannounced`]).
    pub(crate) unannounced: ClassSet,
    /// The paths of the view's entries on slots the Tree holds unbound — a watch the sensor refused,
    /// or one that left with its object — scanned as they are read: every unbound slot of the Tree,
    /// another watch's among them, is tested for this watch's claim.
    pub(crate) entries: I,
}

impl<'a, I: Iterator<Item = &'a Arc<Path>>> UnwatchedEntries<I> {
    /// What a read takes of it: the whole subtree where the mask leaves a class unannounced, which
    /// holds every entry, so the entries are never scanned there; each entry's path otherwise.
    pub(crate) fn into_scope(self) -> PathScope {
        if self.unannounced.is_empty() {
            PathScope::Paths(self.entries.cloned().collect())
        } else {
            PathScope::Whole
        }
    }
}

impl Engine {
    /// Precondition gate for a burst's transitions. Returns `true` iff `id` is live and in a state
    /// `helper` may be called in ([`admits`]); on a state mismatch emits
    /// [`Diagnostic::InvalidBurstTransition`] and returns `false`. A stale `WatchId` (no live slot)
    /// is a benign post-detach race and returns `false` silently — the diagnostic is reserved for
    /// genuine state-machine routing breaches.
    ///
    /// **Why a gate rather than ad-hoc match-and-return.** A `let ... else { return; }` projection
    /// would silently drop a misrouted call. Routing the precondition through this gate keeps the
    /// silent-return semantics on stale ids (the engine already handles slot reaping at the dispatch
    /// level) while surfacing routing breaches as a typed diagnostic — operators see the helper
    /// name + observed state and can map straight back to the caller. A diagnostic rather than an
    /// assert: it is visible in dev/CI and release builds alike, where a `debug_assert!` would panic
    /// in dev/CI and silently misroute in release.
    ///
    /// A gate stops at the burst's side of the fire. The ends of a burst ([`Self::end_burst`],
    /// [`Self::abandon_burst`]) bypass it, and so does each edge a caller takes itself through
    /// [`crate::model::Watches::write_burst`]: that caller — an overflow's snapshot, a probe response
    /// the gate routed, a conclusion — already proved the state, so a routing diagnostic there would
    /// be spurious, and an edge that finds no burst it is of writes nothing.
    fn require(&self, id: WatchId, helper: BurstHelper, out: &mut StepOutput) -> bool {
        let Some(watch) = self.watches.get(id) else {
            return false;
        };
        let observed = watch.state().discriminant();
        if admits(helper, observed) {
            return true;
        }
        out.diagnostics.push(Diagnostic::InvalidBurstTransition {
            watch: watch.reference(id),
            helper,
            observed,
        });
        false
    }

    /// Nothing `id` read vouches for its tree — it has read none of it, or an overflow lost word of
    /// it — so it reads the whole subtree at once, and at every later closing read
    /// ([`HeldAnchor::renew_burst`]): silence before that read proves nothing, so a `settle` spent
    /// waiting for it is a wait no reader needs. A run that is awaited is no burst to renew: what
    /// would send one here waits for the read after it. `asked` is what asks for quiet, where
    /// anything does.
    ///
    /// The deadline bounds that read as it bounds the window: reached while the read is in flight
    /// (a slow disk, NFS), its answer is the burst's last, and a run it forces is told by what opened
    /// the window.
    pub(crate) fn read_whole_subtree(
        &mut self, id: WatchId, asked: Option<WindowOrigin>, now: Instant, out: &mut StepOutput,
    ) {
        if !self.require(id, BurstHelper::ReadWholeSubtree, out) {
            return;
        }
        // A walk in flight may have read before the loss, or another tree. No wire `Cancel` goes:
        // the read sent here supersedes it at the prober, which holds one expectation per owner.
        let _ = self.take_owner_probe(id);
        self.watches.write_burst(id, |held, spec| held.renew_burst(asked, now, spec));
        // The read goes at once, over the rest the burst was born to or was in.
        self.transition_to_verifying(id, Reach::Close, now, out);
    }

    /// `note` is told to `id`, from `origin`, for its next read ([`HeldAnchor::note`]). At rest over
    /// nothing read, its first read given up, the watch has no view for a look to stand on: it reads
    /// the whole subtree at once, asked for quiet where the note says ([`Self::read_whole_subtree`]).
    ///
    /// A watch without its anchor is told nothing. An event's dispatch filters it at the source,
    /// and a bind compares a view, which a held anchor alone has: the gate says such a breach. Each
    /// caller narrates its own cause.
    pub(crate) fn note(
        &mut self, id: WatchId, note: &EntryNote, origin: NoteOrigin, now: Instant,
        out: &mut StepOutput,
    ) {
        if !self.require(id, BurstHelper::Note, out) {
            return;
        }
        match self.watches.get(id).and_then(Watch::held).map(|held| (held.burst(), held.view())) {
            Some((None, None)) => self.read_whole_subtree(id, Some(note.into()), now, out),
            Some(_) | None => {
                self.watches.write_burst(id, |held, spec| held.note(note, origin, now, spec));
            }
        }
    }

    /// The burst holds no walk, and rests for the read it takes next ([`HeldAnchor::rest_burst`])
    /// until the instant that read is due: one already past is taken in the tick that rested it or
    /// the next, and nothing here reads the clock.
    pub(crate) fn transition_to_batching(&mut self, watch: WatchId, out: &mut StepOutput) {
        if !self.require(watch, BurstHelper::TransitionToBatching, out) {
            return;
        }
        debug_assert!(
            self.probe_correlation(watch).is_none(),
            "transition_to_batching with a probe in flight (watch = {watch:?})",
        );
        self.watches.write_burst(watch, HeldAnchor::rest_burst);
    }

    /// `id`'s walk had cause to read each directory of `unread` and could not: each that is news to
    /// its burst is named ([`Diagnostic::QuiescenceUnreadable`],
    /// [`crate::model::ViewDebt::note_unread`]).
    pub(crate) fn name_unread<'a>(
        &mut self, id: WatchId, unread: impl IntoIterator<Item = &'a Arc<Path>>,
        out: &mut StepOutput,
    ) {
        // Taken before what the watch holds is lent, which holds the registry whole.
        let Some(reference) = self.watches.get(id).map(|watch| watch.reference(id)) else {
            return;
        };
        self.watches.write_burst(id, |held, _| {
            for dir in unread {
                if held.debt_mut().note_unread(dir) {
                    out.diagnostics.push(Diagnostic::QuiescenceUnreadable {
                        watch: reference.clone(),
                        unread: Arc::clone(dir).into(),
                    });
                }
            }
        });
    }

    /// Phase: any before the fire → `Verifying`, a walk of `reach` sent at `now`
    /// ([`HeldAnchor::send_read`]). Mints a fresh correlation; emits `ProbeOp::Probe`.
    ///
    /// **What it reads.** A look, the listings that moved and those that held what left
    /// ([`crate::model::ViewDebt::look`]); a closing read, everything said since the last walk, all
    /// that is owed, and what no watch speaks for ([`crate::model::ViewDebt::closing_read`],
    /// [`Self::unwatched_entries`]): one value, built once, from which the walk's root and its
    /// obligation follow ([`walk`]).
    pub(crate) fn transition_to_verifying(
        &mut self, id: WatchId, reach: Reach, now: Instant, out: &mut StepOutput,
    ) {
        if !self.require(id, BurstHelper::TransitionToVerifying, out) {
            return;
        }
        // No probe may already be in flight — the construct-armed slot below would strand its
        // correlation. `Batching` and `Draining` carry no slot, and a caller off `Verifying` has
        // disarmed its own; the assert is the loud dev/CI backstop.
        debug_assert!(
            self.probe_correlation(id).is_none(),
            "transition_to_verifying with a probe already in flight \
             (the construct-armed slot would strand the prior correlation, \
             watch = {id:?})",
        );

        // The read is *loud*: `require` proved an anchor held and nothing mutates watch state between
        // the gate and here, so a `None` is a broken state machine, not a silent no-probe wedge.
        let Some((root, obligation)) = self.watches.get(id).and_then(|watch| {
            let debt = watch.held()?.debt();
            let read = match reach {
                Reach::Look => debt.look(),
                Reach::Close => debt.closing_read(|| self.unwatched_entries(id).into_scope()),
            };
            // A burst is born over something said or owed, and its conclusion alone discharges it:
            // a read of nothing is a should-never, which degrades to the whole subtree.
            Some(walk(watch, read).unwrap_or_else(|| {
                debug_assert!(
                    false,
                    "transition_to_verifying: nothing to read for watch {id:?}; \
                     degrading to the whole subtree",
                );
                (EntryPath::BASE, ProofObligation::WholeSubtree)
            }))
        }) else {
            unreachable!(
                "transition_to_verifying: watch {id:?} without its anchor \
                 after require proved it held"
            );
        };

        // The arm is as loud as the read above: a slot that finds no burst to hold it drops armed,
        // and panics in every build. It and the choke's correlation read-back are co-required:
        // read-back stops a stranded correlation on the wire, the loud arm a silent no-probe wedge
        // — neither subsumes the other.
        let slot = ProbeSlot::armed(self.correlations.next());
        self.watches.write_burst(id, |held, _| {
            held.send_read(reach, slot, root, obligation, now);
        });

        self.emit_owner_probe(id, out);
    }

    /// What `watch`'s view holds that no kernel watch speaks for. Every closing read reads it, so
    /// an entry no event can name is quiet on two reads that bracket the window: the view before
    /// it, and the closing read at its end. A rebase reads it too: no event names what such an entry
    /// did while the command ran.
    #[must_use]
    pub(crate) fn unwatched_entries(
        &self, watch: WatchId,
    ) -> UnwatchedEntries<impl Iterator<Item = &Arc<Path>> + '_> {
        let key = ClaimKey::Descendant(watch);
        UnwatchedEntries {
            unannounced: self.watches.get(watch).map_or(ClassSet::EMPTY, Watch::unannounced),
            entries: self.tree.unbound().filter_map(move |id| {
                let resource = self.tree.get(id)?;
                resource.claims().contains_key(&key).then_some(resource.path())
            }),
        }
    }

    /// The walk watch `id`'s rebase, sent now, takes: what the run left to read
    /// ([`crate::model::ViewDebt::rebase`]), rooted as a closing read is ([`walk`]) — at the anchor,
    /// a run that wrote one file at depth would list every level above it at each exit; `None` where
    /// it left nothing. Asked at the run's last completion, where the watch is past its fire: a miss
    /// there is a broken state machine, never a run that left nothing to read.
    #[must_use]
    pub(crate) fn rebase_walk(&self, id: WatchId) -> Option<(EntryPath, ProofObligation)> {
        let Some((watch, held, burst)) =
            self.watches.get(id).and_then(|w| Some((w, w.held()?, w.post_fire_burst()?)))
        else {
            unreachable!(
                "rebase_walk: watch {id:?} not past its fire at its run's last completion"
            );
        };
        let unwatched = || self.unwatched_entries(id).into_scope();
        walk(watch, held.debt().rebase(burst.absorbed(), unwatched))
    }

    /// Phase: `Verifying` → `Draining`, the burst's run held back ([`HeldAnchor::drain_burst`]). A
    /// sweep rests it for its reconfirm read once nothing holds it ([`Self::sweep_draining`]).
    pub(crate) fn transition_to_draining(&mut self, watch: WatchId, out: &mut StepOutput) {
        if !self.require(watch, BurstHelper::TransitionToDraining, out) {
            return;
        }
        self.watches.write_burst(watch, |held, _| held.drain_burst());
    }

    /// Phase: `Verifying` → `Awaiting`, the burst, concluded by `reason`, crossing its fire
    /// ([`HeldAnchor::fire_burst`]).
    ///
    /// `run` is the fire's Effects, at least one. `Awaiting` holds it until each has completed, and
    /// the last routes on ([`Self::on_effect_complete`]). The burst past its fire is due at nothing:
    /// each command is bounded by its own deadline, where it runs, and a run ends at its last
    /// completion alone.
    pub(crate) fn transition_to_awaiting(
        &mut self, id: WatchId, run: Run, reason: &StableReason, out: &mut StepOutput,
    ) {
        if !self.require(id, BurstHelper::TransitionToAwaiting, out) {
            return;
        }
        self.watches.write_burst(id, |held, _| held.fire_burst(run, reason));
    }

    /// Phase: `Awaiting → Rebasing` — the run is over, at its last completion, and its one read is
    /// sent at `now`: the walk rooted at `root`, to read `obligation` ([`Self::rebase_walk`]). A
    /// fresh correlation is minted and the `Rebasing` phase is written armed with it
    /// ([`HeldAnchor::send_rebase`]), in one move: the slot *is* the phase, so one probe per watch
    /// holds by representability (`Awaiting` holds no slot). [`Self::emit_owner_probe`] reads the
    /// walk back off the phase.
    ///
    /// **Early return off the fire.** Every caller has verified that the watch awaits its run before
    /// reaching here. Defensively early-returning anywhere else matches `transition_to_verifying`'s
    /// strict policy and avoids the latent bug where a stray call mints a correlation and emits a
    /// Probe op while failing to write the phase — stranding the correlation, whose late response
    /// would stale-detect against an unarmed state.
    pub(crate) fn transition_to_rebasing(
        &mut self, watch: WatchId, root: EntryPath, obligation: ProofObligation, now: Instant,
        out: &mut StepOutput,
    ) {
        if !self.require(watch, BurstHelper::TransitionToRebasing, out) {
            return;
        }
        debug_assert!(
            self.probe_correlation(watch).is_none(),
            "transition_to_rebasing with a probe already in flight \
             (the construct-armed slot would strand the prior correlation, \
             watch = {watch:?})",
        );

        // As loud as a read's before its fire: a slot that finds no run drops armed, and panics.
        let slot = ProbeSlot::armed(self.correlations.next());
        self.watches.write_burst(watch, |held, _| held.send_rebase(slot, root, obligation, now));

        // The choke reads the correlation, the root and the obligation back off the `Rebasing` phase.
        self.emit_owner_probe(watch, out);
    }

    /// Rest each draining watch ([`crate::model::Watches::draining`]) that nothing holds
    /// ([`crate::coverage::is_held`]): it rests for its reconfirm read, taken in this tick or the
    /// next where its window has closed already. The query is the judge, so a call where no hold
    /// dropped rests nothing.
    ///
    /// The query is asked of every draining watch, not of the chain above the watch whose hold
    /// dropped: the removal of a watch between them takes a draining watch off that chain, and a
    /// run kept past a watch holds a watch of its name wherever that one stands.
    pub(crate) fn sweep_draining(&mut self, out: &mut StepOutput) {
        let reconfirm: SmallVec<[WatchId; 4]> = self
            .watches
            .draining()
            .filter(|(_, watch)| {
                !crate::coverage::is_held(
                    &self.tree,
                    &self.watches,
                    watch,
                    &mut self.coverage_scratch,
                )
            })
            .map(|(id, _)| id)
            .collect();
        for id in reconfirm {
            self.transition_to_batching(id, out);
        }
    }

    /// The burst ends where a walk's answer, a conclusion that started no run, or a run that left
    /// nothing to read ended it — never a teardown, whose world changed under it: another is born
    /// in its place where its view is owed anything still, and the watch rests otherwise
    /// ([`HeldAnchor::end_burst`]).
    ///
    /// Either may drop a hold — a watch at rest holds no one, nor does a burst an `absorb` takes in
    /// ([`Watch::holds_ancestors`]) — so the draining watches are swept once it stands
    /// ([`Self::sweep_draining`]). No claim is released or installed. The burst born rests for its
    /// first read, settle-debounced and deadline-bounded as any, so it cannot livelock.
    ///
    /// **Its read is consumed first.** The burst drops here, and a slot dropped armed panics
    /// ([`ProbeSlot`]): a response disarms it before it is dispatched ([`Self::on_probe_response`]),
    /// and an awaited run holds none.
    pub(crate) fn end_burst(&mut self, id: WatchId, now: Instant, out: &mut StepOutput) {
        debug_assert!(
            self.probe_correlation(id).is_none(),
            "end_burst: its read still in flight (watch = {id:?})",
        );
        self.watches.write_burst(id, |held, spec| held.end_burst(now, spec));
        self.sweep_draining(out);
    }

    /// The burst ends over a walk that read nothing into the view ([`HeldAnchor::abandon_burst`]),
    /// as [`Self::end_burst`] ends one: its contract on the read is this one's.
    pub(crate) fn abandon_burst(&mut self, id: WatchId, now: Instant, out: &mut StepOutput) {
        debug_assert!(
            self.probe_correlation(id).is_none(),
            "abandon_burst: its read still in flight (watch = {id:?})",
        );
        self.watches.write_burst(id, |held, spec| held.abandon_burst(now, spec));
        self.sweep_draining(out);
    }
}

/// Whether `helper` may be called on a watch whose state is `observed`: a watch is told a note, and
/// its tree read whole, anew, wherever its anchor is held; a burst is written before its fire by
/// every pre-fire writer, and rebased past it. Total over [`BurstHelper`], so a writer has its
/// precondition from the commit that adds it.
const fn admits(helper: BurstHelper, observed: WatchStateDiscriminant) -> bool {
    match helper {
        BurstHelper::ReadWholeSubtree | BurstHelper::Note => {
            !matches!(observed, WatchStateDiscriminant::Pending)
        }
        BurstHelper::TransitionToBatching
        | BurstHelper::TransitionToVerifying
        | BurstHelper::TransitionToDraining
        | BurstHelper::TransitionToAwaiting => {
            matches!(observed, WatchStateDiscriminant::ActivePreFire)
        }
        BurstHelper::TransitionToRebasing => {
            matches!(observed, WatchStateDiscriminant::ActivePostFire)
        }
    }
}

/// Descend `listing` along `below`, a path under the directory it lists, and return the path where
/// the descent stops: at the first component `listing` does not hold as a directory it read. A walk
/// rooted there has its prior in `listing`, and its answer grafts — the splice resolves the same
/// names through the same listings.
///
/// A leaf, a boundary and an unlisted name each stop the descent one level up, so every stop moves
/// the root only *up*: the result is an ancestor-or-equal of `below`.
fn listed_ancestor(listing: &Arc<DirSnapshot>, below: &Path) -> EntryPath {
    below
        .components()
        .scan(listing, |frame, component| {
            // A non-UTF-8 component names nothing a listing can hold.
            let name = component.as_os_str().to_str()?;
            *frame = frame.find_covered_dir(name)?;
            Some(name)
        })
        .collect()
}

/// Where a walk sent to read `read` roots, and what it must read afresh there — one value, so the
/// two cannot diverge — on either side of the fire; `None` where `read` holds nothing:
///
/// - The whole subtree owed → the anchor, `WholeSubtree`.
/// - Nothing to read → `None`, before any listing is asked for: a file anchor's empty read is no
///   read.
/// - No listing to stand on → the anchor, `WholeSubtree`. A file anchor's view is a leaf: kqueue
///   per-file FDs surface events at the file directly, and the walker's
///   [`specter_core::ProbeRead::AnchorFile`] arm lstat's it, the whole of what the anchor is. A walk
///   sent over no view — a Seed's, before its first fully read answer — has nothing to root at or
///   to skip against, so it reads the whole subtree, and says so.
/// - Paths → their chains, rooted at the deepest directory on the way to their component-LCA that
///   the watch's view lists as read ([`listed_ancestor`]); an LCA not under the watch's path starts
///   no descent. Graftability is read where it is defined: the response splices into the view at
///   the root, which takes a read listing at every hop, and the emission ships the root's own listing
///   as the walk's prior. The descent moves the root only up from the LCA, so no chain is clipped.
pub(crate) fn walk(watch: &Watch, read: PathScope) -> Option<(EntryPath, ProofObligation)> {
    let PathScope::Paths(paths) = read else {
        return Some((EntryPath::BASE, ProofObligation::WholeSubtree));
    };
    let chains = NonEmptyPathSet::new(paths.into())?;
    Some(match watch.view_dir() {
        Some(listing) => (
            chains
                .lowest_common_ancestor()
                .strip_prefix(watch.path())
                .map_or(EntryPath::BASE, |below| listed_ancestor(listing, below)),
            ProofObligation::Chains(chains),
        ),
        None => (EntryPath::BASE, ProofObligation::WholeSubtree),
    })
}

#[cfg(test)]
mod tests {
    use crate::Engine;
    use crate::input::Input;
    use crate::model::{
        Deadline, EntryNote, HeldAnchor, NoteOrigin, PathScope, PreFireBurst, PreFirePhase, Reach,
        ViewDebt, Watch, WindowOpening,
    };
    use crate::output::StepOutput;
    use crate::testkit::{
        Harness, MAX_SETTLE, NO_EVENTS, SETTLE, anchor_request, first_probe_correlation,
        probe_requests, seed_to_idle_with, watches,
    };
    use specter_core::testkit::{
        anchor_ok, covered, dir_snapshot, dir_snapshot_nested, entry_path, file_leaf, proven,
    };
    use specter_core::{
        ChildEntry, ClassSet, DirSnapshot, EntryKind, EntryPath, FsIdentity, LeafEntry,
        ProbeFailure, ProbeOutcome, ProbeRead, ProofAuthority, ProofObligation, ResourceId,
        ResourceKind, SubtreeScan, SubtreeWalk, WatchId, WatchRequest, WindowOrigin, WindowTrigger,
    };
    use std::collections::BTreeSet;
    use std::num::NonZeroU32;
    use std::path::Path;
    use std::sync::Arc;
    use std::time::{Duration, Instant, UNIX_EPOCH};

    /// A mask that announces both classes of a subtree's proof, so a closing read reads the chains
    /// of what the burst was told and owes, rooted at their listed ancestor — the shape the root
    /// and chains pins below lock. A mask that misses a class opts into [`NO_EVENTS`] explicitly.
    const EVENTS_COMPLETE: ClassSet = ClassSet::SUBTREE_CHANGES;

    /// `w` on `anchor`, attached through a harness over a disk that holds it, the engine handed over
    /// and its Seed's read answered `seed`: at rest, its claims held, over the view the answers a
    /// cell builds by hand agree with.
    fn seeded(
        anchor: &str, scan: SubtreeScan, events: ClassSet, seed: ProbeOutcome,
    ) -> (Engine, WatchId) {
        let mut harness = Harness::new([anchor]);
        let path = anchor.trim_end_matches('/');
        harness.attach(WatchRequest { scan, events, ..anchor_request("w", path) });
        let (watch, now) = (harness.watch("w").id(), harness.now());
        let mut engine = harness.into_engine();
        let _ = seed_to_idle_with(&mut engine, watch, seed, now);
        (engine, watch)
    }

    /// `w` on `/anchor`, at rest over an empty directory.
    fn engine_with_watch() -> (Engine, WatchId) {
        let empty = proven(dir_snapshot(&[]));
        seeded("/anchor/", SubtreeScan::builder().build(), EVENTS_COMPLETE, empty)
    }

    /// `w` on `/root` under `mask`, at rest over its two read directories `a` and `b` —
    /// [`EVENTS_COMPLETE`] for the root and chains pins, [`NO_EVENTS`] for a mask that leaves the
    /// whole subtree to every close. Hands back the slots of `/root`, `a` and `b`.
    fn engine_with_two_children_masked(
        mask: ClassSet,
    ) -> (Engine, WatchId, ResourceId, ResourceId, ResourceId) {
        let view = dir_snapshot_nested(&[
            ("a", covered(dir_snapshot(&[]))),
            ("b", covered(dir_snapshot(&[]))),
        ]);
        let (engine, watch) = seeded("/root/", SubtreeScan::builder().build(), mask, proven(view));
        let root = engine.watches.get(watch).expect("at rest").anchor();
        let child = |name| engine.tree.find(root, name).expect("its view lists it");
        let (a, b) = (child("a"), child("b"));
        (engine, watch, root, a, b)
    }

    /// [`engine_with_two_children_masked`] with the mask that hears both classes — the common case.
    fn engine_with_two_children() -> (Engine, WatchId, ResourceId, ResourceId, ResourceId) {
        engine_with_two_children_masked(EVENTS_COMPLETE)
    }

    /// `w` on `/root` under `scan`, of the mask that hears both classes, at rest over `snapshot`:
    /// hands back the slot of `/root` and of each anchor-relative path of `slots`, which the view's
    /// commit claimed.
    fn engine_listing(
        scan: SubtreeScan, snapshot: Arc<DirSnapshot>, slots: &[&str],
    ) -> (Engine, WatchId, ResourceId, Vec<ResourceId>) {
        let (engine, watch) = seeded("/root/", scan, EVENTS_COMPLETE, proven(snapshot));
        let root = engine.watches.get(watch).expect("at rest").anchor();
        let slots = slots
            .iter()
            .map(|relative| {
                engine
                    .tree
                    .find_descendant(root, &entry_path(relative))
                    .expect("its view's commit claimed it")
            })
            .collect();
        (engine, watch, root, slots)
    }

    /// `w` on the file `/parentdir/main.rs`, at rest over its read: hands back the file's slot.
    fn engine_with_file_anchor() -> (Engine, WatchId, ResourceId) {
        let one_level = SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build();
        let read = anchor_ok(file_leaf(EntryKind::File, 1));
        let (engine, watch) = seeded("/parentdir/main.rs", one_level, EVENTS_COMPLETE, read);
        let file_anchor = engine.watches.get(watch).expect("at rest").anchor();
        (engine, watch, file_anchor)
    }

    /// The live resource's materialised path — the chain a change at it is noted by, and what
    /// anchor-rooted resolution re-descends. Panics on a stale id (a fixture bug).
    fn rpath(engine: &Engine, resource: ResourceId) -> Arc<Path> {
        Arc::clone(engine.tree.get(resource).expect("live resource").path())
    }

    /// What `watch`'s view is owed.
    fn debt(engine: &Engine, watch: WatchId) -> &ViewDebt {
        engine.watches.get(watch).and_then(Watch::held).map(HeldAnchor::debt).expect("an anchor")
    }

    #[test]
    fn read_whole_subtree_at_rest_reads_at_its_birth_and_emits_probe() {
        let (mut engine, watch) = engine_with_watch();
        let mut out = StepOutput::default();
        let now = Instant::now();
        engine.read_whole_subtree(watch, None, now, &mut out);

        // A Seed reads at its birth: Verifying at construction, ProbeSlot armed. The whole subtree
        // is owed, and no window is open: nothing asked the burst for quiet.
        let burst = engine.watches.get(watch).and_then(Watch::pre_fire_burst).expect("a burst");
        assert!(matches!(burst.phase(), PreFirePhase::Verifying { .. }));
        assert!(matches!(debt(&engine, watch).owed(), PathScope::Whole), "the whole is owed");
        assert_eq!(burst.opened, None, "nothing asked a cold Seed for quiet");

        // It is next due at its deadline: its read went over the rest it was born to.
        assert_eq!(engine.next_due(), Some(now + MAX_SETTLE));

        // Probe emitted at construction.
        assert_eq!(out.probe_ops().len(), 1);
        let _ = engine.cancel_all_probes();
    }

    /// Read whole anew, a burst before its fire stands: its deadline is its own still, and its window
    /// stands but where an entry asks for quiet, which opens it there. The read goes in place of
    /// the one in flight.
    #[test]
    fn read_whole_subtree_in_a_burst_moves_its_window_only_where_asked() {
        let path = |path: &str| -> Arc<Path> { Arc::from(Path::new(path)) };
        let t0 = Instant::now();
        let t1 = t0 + SETTLE;
        let asked =
            |entry| WindowOrigin { by: WindowTrigger::Event, path: Some(path(entry).into()) };
        for (asks, at, origin) in
            [(None, t0, asked("/anchor/a")), (Some(asked("/anchor")), t1, asked("/anchor"))]
        {
            let (mut engine, watch) = engine_with_watch();
            let mut out = StepOutput::default();
            engine.note(
                watch,
                &EntryNote::File(path("/anchor/a")),
                NoteOrigin::Event,
                t0,
                &mut out,
            );
            engine.transition_to_verifying(watch, Reach::Close, t0, &mut out);

            engine.read_whole_subtree(watch, asks, t1, &mut out);

            let burst = engine.watches.get(watch).and_then(Watch::pre_fire_burst).expect("a burst");
            assert_eq!(burst.deadline(), Deadline::Armed(t0 + MAX_SETTLE), "the same burst");
            assert_eq!(burst.opened, Some(WindowOpening { at, origin }));
            assert!(
                matches!(burst.phase(), PreFirePhase::Verifying { sent, .. } if *sent == t1),
                "it reads at once: {:?}",
                burst.phase(),
            );
            let _ = engine.cancel_all_probes();
        }
    }

    /// A burst a listing's note starts at rest rests for a look due at its birth, and sends no walk:
    /// the step that takes what is due sends it, after the drain that named it.
    #[test]
    fn a_note_at_rest_starts_a_burst_that_rests_for_its_look_and_sends_no_read() {
        let (mut engine, watch) = engine_with_watch();
        let (now, mut out) = (Instant::now(), StepOutput::default());
        let resource = engine.watches.get(watch).unwrap().anchor();
        let resource_path = rpath(&engine, resource);
        engine.note(
            watch,
            &EntryNote::Listing(Arc::clone(&resource_path)),
            NoteOrigin::Event,
            now,
            &mut out,
        );

        let burst = engine.watches.get(watch).and_then(Watch::pre_fire_burst).expect("a burst");
        let rests_for = burst.rest(debt(&engine, watch), SETTLE);
        assert_eq!(rests_for, (Reach::Look, now), "it rests for a look");
        assert_eq!(engine.next_due(), Some(now), "its look is due at its birth");
        assert!(out.probe_ops().is_empty());
    }

    #[test]
    fn transition_to_verifying_mints_correlation_and_emits_probe() {
        let (mut engine, watch) = engine_with_watch();
        let mut out = StepOutput::default();
        let resource = engine.watches.get(watch).unwrap().anchor();
        let resource_path = rpath(&engine, resource);
        engine.note(
            watch,
            &EntryNote::Listing(Arc::clone(&resource_path)),
            NoteOrigin::Event,
            Instant::now(),
            &mut out,
        );
        let mut out = StepOutput::default();

        engine.transition_to_verifying(watch, Reach::Close, Instant::now(), &mut out);

        assert!(matches!(
            engine.watches.get(watch).and_then(Watch::pre_fire_burst).map(PreFireBurst::phase),
            Some(PreFirePhase::Verifying { .. })
        ));
        let correlation =
            engine.probe_correlation(watch).expect("Verifying probe in flight on the state slot");

        // Output: one Probe whose correlation matches.
        assert_eq!(first_probe_correlation(&out), Some(correlation));
        let _ = engine.cancel_all_probes();
    }

    /// One look takes the listings and the departures its drain named, leaving the files to the
    /// closing read. Its answer rests the burst twenty times what the look cost, counted from the
    /// answer.
    #[test]
    fn a_look_takes_its_drains_listings_and_rests_twenty_times_its_cost() {
        let (mut engine, watch, root, a, b) = engine_with_two_children();
        let (root_path, path_a, path_b) =
            (rpath(&engine, root), rpath(&engine, a), rpath(&engine, b));
        let (t0, mut out) = (Instant::now(), StepOutput::default());
        engine.note(
            watch,
            &EntryNote::Listing(Arc::clone(&path_a)),
            NoteOrigin::Event,
            t0,
            &mut out,
        );
        engine.note(
            watch,
            &EntryNote::File(Arc::from(root_path.join("f"))),
            NoteOrigin::Event,
            t0,
            &mut out,
        );
        engine.note(
            watch,
            &EntryNote::Gone(Arc::from(path_b.join("x"))),
            NoteOrigin::Event,
            t0,
            &mut out,
        );

        let out = engine.dispatch(Input::Due, t0);
        match &probe_requests(&out).next().expect("a probe emitted").read {
            ProbeRead::Subtree(SubtreeWalk {
                obligation: ProofObligation::Chains(chains), ..
            }) => {
                let read: Vec<&Path> = chains.iter().map(AsRef::as_ref).collect();
                assert_eq!(
                    read,
                    [&*path_a, &*path_b],
                    "the listing, and the one that held what left"
                );
            }
            other => panic!("a look reads chains; got {other:?}"),
        }

        let cost = Duration::from_millis(2);
        let view = dir_snapshot_nested(&[
            ("a", covered(dir_snapshot(&[]))),
            ("b", covered(dir_snapshot(&[]))),
        ]);
        let _ = crate::testkit::answer_probe(&mut engine, watch, proven(view), t0 + cost);
        let mut out = StepOutput::default();
        engine.note(
            watch,
            &EntryNote::Listing(Arc::clone(&path_a)),
            NoteOrigin::Event,
            t0 + cost,
            &mut out,
        );
        assert_eq!(engine.next_due(), Some(t0 + cost + cost * 20), "its rest, then a look");
        let _ = engine.cancel_all_probes();
    }

    /// A look leaves the files to the closing read, which is still told them: a write heard in `a`,
    /// then a listing's event in `b`, takes a look at `b`, and the closing read that shows the write
    /// finds it announced and concludes.
    #[test]
    fn a_closing_read_after_a_look_is_still_told_the_files() {
        let file = |size| {
            let leaf = LeafEntry::synthetic(
                EntryKind::File,
                size,
                UNIX_EPOCH,
                FsIdentity::synthetic(1, 0),
            );
            dir_snapshot_nested(&[("f", ChildEntry::Leaf(leaf))])
        };
        let view = |size| {
            dir_snapshot_nested(&[("a", covered(file(size))), ("b", covered(dir_snapshot(&[])))])
        };
        let (mut engine, watch, root, _) =
            engine_listing(SubtreeScan::builder().build(), view(0), &["a", "b"]);
        let root_path = rpath(&engine, root);
        let (t0, mut out) = (Instant::now(), StepOutput::default());
        engine.note(
            watch,
            &EntryNote::File(Arc::from(root_path.join("a/f"))),
            NoteOrigin::Event,
            t0,
            &mut out,
        );
        engine.note(
            watch,
            &EntryNote::Listing(Arc::from(root_path.join("b"))),
            NoteOrigin::Event,
            t0,
            &mut out,
        );
        let _ = engine.dispatch(Input::Due, t0);
        let _ = crate::testkit::answer_probe(&mut engine, watch, proven(dir_snapshot(&[])), t0);

        let _ = engine.dispatch(Input::Due, t0 + SETTLE);
        let out = crate::testkit::answer_probe(&mut engine, watch, proven(view(5)), t0 + SETTLE);

        assert_eq!(out.effects().len(), 1, "the write the burst was told is no surprise");
        let _ = engine.cancel_all_probes();
    }

    /// A look is never the burst's last: one answered past the deadline, showing an entry for the
    /// first time, fires nothing, and the closing read the reached deadline owes goes at once.
    #[test]
    fn a_look_answered_at_a_reached_deadline_is_followed_by_the_closing_read() {
        let (mut engine, watch, _root, a, _b) = engine_with_two_children();
        let (t0, mut out) = (Instant::now(), StepOutput::default());
        engine.note(watch, &EntryNote::Listing(rpath(&engine, a)), NoteOrigin::Event, t0, &mut out);
        let _ = engine.dispatch(Input::Due, t0);
        let reached = t0 + MAX_SETTLE;
        let _ = engine.dispatch(Input::Due, reached);

        let shown = dir_snapshot(&[("new", EntryKind::File, 1)]);
        let out = crate::testkit::answer_probe(&mut engine, watch, proven(shown), reached);

        assert!(out.effects().is_empty(), "a look's answer concludes nothing");
        assert!(
            matches!(
                engine.watches.get(watch).and_then(Watch::pre_fire_burst).map(PreFireBurst::phase),
                Some(PreFirePhase::Verifying { reach: Reach::Close, .. })
            ),
            "the deadline's closing read follows at once",
        );
        let _ = engine.cancel_all_probes();
    }

    /// Nor is a look that could not read: answered unread, or failed for want of a resource, past
    /// the deadline, it is followed by the closing read at once.
    #[test]
    fn a_look_that_could_not_read_at_a_reached_deadline_is_followed_by_the_closing_read() {
        let denied = BTreeSet::from([Arc::from(Path::new("/root/a/x"))]);
        let unread = ProbeOutcome::SubtreeProven {
            snapshot: dir_snapshot(&[]),
            authority: ProofAuthority::certify(denied),
        };
        let wanting = ProbeOutcome::Failed(ProbeFailure::Pressure { errno: 24 });
        for answer in [unread, wanting] {
            let (mut engine, watch, _root, a, _b) = engine_with_two_children();
            let (t0, mut out) = (Instant::now(), StepOutput::default());
            engine.note(
                watch,
                &EntryNote::Listing(rpath(&engine, a)),
                NoteOrigin::Event,
                t0,
                &mut out,
            );
            let _ = engine.dispatch(Input::Due, t0);
            let reached = t0 + MAX_SETTLE;
            let _ = engine.dispatch(Input::Due, reached);

            let _ = crate::testkit::answer_probe(&mut engine, watch, answer, reached);

            assert!(
                matches!(
                    engine
                        .watches
                        .get(watch)
                        .and_then(Watch::pre_fire_burst)
                        .map(PreFireBurst::phase),
                    Some(PreFirePhase::Verifying { reach: Reach::Close, .. })
                ),
                "the deadline's closing read follows at once",
            );
            let _ = engine.cancel_all_probes();
        }
    }

    /// A look leaves what the burst could not read as it is — it was not sent for it — and a closing
    /// read that reads all it was sent for clears it, so a directory that closes again is named
    /// again.
    #[test]
    fn only_a_closing_read_clears_what_the_burst_could_not_read() {
        let (mut engine, watch, root, _a, b) = engine_with_two_children();
        let (root_path, path_b) = (rpath(&engine, root), rpath(&engine, b));
        let (now, mut out) = (Instant::now(), StepOutput::default());
        let unread = |engine: &Engine| -> Vec<Arc<Path>> {
            debt(engine, watch).unread().iter().map(Arc::clone).collect()
        };
        let read = |engine: &mut Engine| {
            engine.watches.write_burst(watch, |held, _| held.note_walk_read(None, now));
        };
        engine.note(watch, &EntryNote::Listing(root_path), NoteOrigin::Event, now, &mut out);
        engine.transition_to_verifying(watch, Reach::Close, now, &mut out);
        let _ = engine.take_owner_probe(watch);
        engine.watches.write_burst(watch, |held, spec| held.note_walk_unread(now, spec));
        engine.name_unread(watch, [&path_b], &mut out);
        engine.transition_to_batching(watch, &mut out);

        engine.transition_to_verifying(watch, Reach::Look, now, &mut out);
        let _ = engine.take_owner_probe(watch);
        read(&mut engine);
        assert_eq!(unread(&engine), [Arc::clone(&path_b)], "a look leaves it");

        engine.transition_to_batching(watch, &mut out);
        engine.transition_to_verifying(watch, Reach::Close, now, &mut out);
        let _ = engine.take_owner_probe(watch);
        read(&mut engine);
        assert!(unread(&engine).is_empty(), "a closing read that read clears it");
    }

    /// A burst ended with its read still in flight is loud rather than silently stranding its
    /// correlation: the end's own assert trips in a debug build, and in a release one the slot's
    /// tripwire as the burst is dropped. A response consumes the slot before it is dispatched.
    #[test]
    #[cfg_attr(
        debug_assertions,
        should_panic(expected = "abandon_burst: its read still in flight")
    )]
    #[cfg_attr(not(debug_assertions), should_panic(expected = "ProbeSlot dropped while armed"))]
    fn a_burst_ended_with_its_read_in_flight_panics_in_either_build() {
        let (mut engine, watch) = engine_with_watch();
        let (now, mut out) = (Instant::now(), StepOutput::default());
        engine.read_whole_subtree(watch, None, now, &mut out);
        assert!(engine.probe_correlation(watch).is_some(), "fixture: its read is in flight");

        engine.abandon_burst(watch, now, &mut out);
    }

    /// A storm of a file's notes on a resting burst moves no instant it is due at: each note moves
    /// the window alone, and the rest's due step rests the burst again at the window's close, where
    /// it reads.
    #[test]
    fn event_storm_during_batching_does_not_amplify_settle() {
        let (mut engine, watch) = engine_with_watch();
        let mut out = StepOutput::default();
        let resource = engine.watches.get(watch).unwrap().anchor();
        let file: Arc<Path> = Arc::from(rpath(&engine, resource).join("f"));
        let t0 = Instant::now();
        engine.note(watch, &EntryNote::File(Arc::clone(&file)), NoteOrigin::Event, t0, &mut out);

        // Ten notes at 5 ms intervals, inside the window the burst opened on.
        let mut last_event = t0;
        for index in 1..=10 {
            last_event = t0 + Duration::from_millis(5 * index);
            let mut out = StepOutput::default();
            engine.note(
                watch,
                &EntryNote::File(Arc::clone(&file)),
                NoteOrigin::Event,
                last_event,
                &mut out,
            );
        }

        let burst = engine.watches.get(watch).and_then(Watch::pre_fire_burst).expect("a burst");
        assert_eq!(
            burst.opened,
            Some(WindowOpening {
                at: last_event,
                origin: WindowOrigin {
                    by: WindowTrigger::Event,
                    path: Some(Arc::clone(&file).into()),
                },
            }),
            "the window opened at the most recent note",
        );
        assert_eq!(engine.next_due(), Some(t0 + SETTLE), "the storm moved no instant");

        let _ = engine.dispatch(Input::Due, t0 + SETTLE);
        assert_eq!(engine.next_due(), Some(last_event + SETTLE), "it rests until the close");

        let _ = engine.dispatch(Input::Due, last_event + SETTLE);
        let final_phase =
            engine.watches.get(watch).and_then(Watch::pre_fire_burst).expect("a burst").phase();
        assert!(
            matches!(final_phase, PreFirePhase::Verifying { .. }),
            "after quiet ≥ settle, it reads; got {final_phase:?}",
        );
        let _ = engine.cancel_all_probes();
    }

    /// A burst's bound falls a `max_settle` after its birth, and no note and no rest moves it.
    #[test]
    fn burst_deadline_unchanged_across_phase_transitions() {
        let (mut engine, watch) = engine_with_watch();
        let (now, mut out) = (Instant::now(), StepOutput::default());
        engine.read_whole_subtree(watch, None, now, &mut out);
        let deadline = |engine: &Engine| {
            engine.watches.get(watch).and_then(Watch::pre_fire_burst).map(PreFireBurst::deadline)
        };
        let armed = Some(Deadline::Armed(now + MAX_SETTLE));
        assert_eq!(deadline(&engine), armed, "a max_settle after its birth");
        let resource = engine.watches.get(watch).unwrap().anchor();
        let resource_path = rpath(&engine, resource);

        engine.note(
            watch,
            &EntryNote::Listing(resource_path),
            NoteOrigin::Event,
            now + SETTLE,
            &mut out,
        );
        let _ = engine.take_owner_probe(watch);
        engine.transition_to_batching(watch, &mut out);
        assert_eq!(deadline(&engine), armed, "no note and no rest moves it");
    }

    #[test]
    fn transition_to_draining_swaps_phase_only() {
        let (mut engine, watch) = engine_with_watch();
        let mut out = StepOutput::default();
        engine.read_whole_subtree(watch, None, Instant::now(), &mut out);
        // A Seed is Verifying at its birth. Production reaches `transition_to_draining` only from a
        // Verifying probe response, which has already disarmed the slot via `take_owner_probe`.
        // Mirror that consume here.
        let _ = engine.take_owner_probe(watch);

        engine.transition_to_draining(watch, &mut out);

        let burst = engine.watches.get(watch).and_then(Watch::pre_fire_burst).expect("a burst");
        assert!(matches!(burst.phase(), PreFirePhase::Draining));
        assert!(
            matches!(debt(&engine, watch).owed(), PathScope::Whole),
            "all it read is owed still"
        );
    }

    // ---------------------------------------------------------------------------
    // Precondition diagnostics
    //
    // The precondition gates upgrade silent-return on state mismatch to a typed diagnostic
    // (`InvalidBurstTransition`). The tests below pin each gate variant by invoking a helper on a
    // deliberately wrong state.
    // ---------------------------------------------------------------------------

    #[test]
    fn precondition_diagnoses_active_helper_called_on_idle() {
        // `transition_to_verifying` requires a burst before its fire. Calling it on a fresh Idle
        // watch triggers the precondition: the helper bails without minting a correlation, without
        // emitting a Probe, and surfaces `InvalidBurstTransition` tagged with `observed: Idle`.
        let (mut engine, watch) = engine_with_watch();
        let mut out = StepOutput::default();

        engine.transition_to_verifying(watch, Reach::Close, Instant::now(), &mut out);

        assert!(out.probe_ops().is_empty(), "helper bails before any probe-side side effects");
        let saw = out.diagnostics.iter().any(|diagnostic| {
            matches!(
                diagnostic,
                specter_core::Diagnostic::InvalidBurstTransition {
                    watch: reference,
                    helper: specter_core::BurstHelper::TransitionToVerifying,
                    observed: specter_core::WatchStateDiscriminant::Idle,
                } if reference.id == watch,
            )
        });
        assert!(
            saw,
            "InvalidBurstTransition emitted with helper + observed tags; got {:?}",
            out.diagnostics,
        );
    }

    #[test]
    fn precondition_on_stale_watch_is_silent() {
        // Stale `WatchId` is a benign post-detach race — no diagnostic. The precondition
        // discriminates "live but wrong state" (loud) from "no longer exists" (silent).
        let (mut engine, watch) = engine_with_watch();
        let _ = engine.dispatch(watches([]), Instant::now());
        let mut out = StepOutput::default();

        engine.transition_to_verifying(watch, Reach::Close, Instant::now(), &mut out);

        assert!(
            out.diagnostics.is_empty(),
            "stale WatchId triggers no diagnostic; got {:?}",
            out.diagnostics,
        );
    }

    // ---------------------------------------------------------------------------
    // A closing read: where it roots over what its burst was told and owes, and what it reads afresh
    // there.
    // ---------------------------------------------------------------------------

    #[test]
    fn transition_to_verifying_on_file_anchor_reads_its_lstat() {
        // File-anchored watch: a Standard burst's walk roots at the anchor itself, not the parent
        // dir. The walk rule reads a File-kind anchor whole before any path-LCA resolution. This
        // test pins that through the emission path — rooting past the anchor would route the probe
        // outside the watch's coverage and (downstream) wholesale-replace `Watch::view` with a Dir
        // snapshot at the parent.
        let (mut engine, watch, file_anchor) = engine_with_file_anchor();
        let mut start_out = StepOutput::default();
        let (file_anchor_path, now) = (rpath(&engine, file_anchor), Instant::now());
        engine.note(
            watch,
            &EntryNote::File(file_anchor_path),
            NoteOrigin::Event,
            now,
            &mut start_out,
        );

        let mut probe_out = StepOutput::default();
        engine.transition_to_verifying(watch, Reach::Close, now, &mut probe_out);

        let request = probe_requests(&probe_out).next().expect("Standard probe emitted");
        let anchor_path = engine.tree.path_of(file_anchor).expect("anchor path resolves");
        assert!(
            matches!(request.read, ProbeRead::AnchorFile) && request.anchor_path == anchor_path,
            "Standard burst on a File-anchored watch must emit a file's lstat at the anchor's \
             path: {request:?}",
        );
        let _ = engine.cancel_all_probes();
    }

    #[test]
    fn a_closing_read_reads_the_chain_of_everything_it_was_told() {
        // The closing read reads the chain of *every* path the burst was told, with no
        // subtree-of-root filter (the root is an ancestor-or-equal of every chain by construction).
        // A listing named at an ancestor (`/root`) and one at a sibling (`/root/b`) both stay beside
        // `/root/a` — none is dropped.
        let (mut engine, watch, root, a, b) = engine_with_two_children();
        let (root_path, path_a, path_b) =
            (rpath(&engine, root), rpath(&engine, a), rpath(&engine, b));
        let now = Instant::now();
        let mut out = StepOutput::default();
        engine.note(
            watch,
            &EntryNote::Listing(Arc::clone(&path_a)),
            NoteOrigin::Event,
            now,
            &mut out,
        );
        engine.note(
            watch,
            &EntryNote::Listing(Arc::clone(&root_path)),
            NoteOrigin::Event,
            now,
            &mut out,
        );
        engine.note(
            watch,
            &EntryNote::Listing(Arc::clone(&path_b)),
            NoteOrigin::Event,
            now,
            &mut out,
        );

        let mut probe_out = StepOutput::default();
        engine.transition_to_verifying(watch, Reach::Close, now, &mut probe_out);

        match &probe_requests(&probe_out).next().expect("a probe emitted").read {
            ProbeRead::Subtree(SubtreeWalk {
                obligation: ProofObligation::Chains(chains), ..
            }) => {
                let has = |want: &Path| chains.iter().any(|p| p.as_ref() == want);
                assert!(has(&path_a), "the trigger is a chain");
                assert!(has(&path_b), "a sibling chain is not filtered");
                assert!(has(&root_path), "an ancestor's chain is not filtered out");
                assert_eq!(chains.iter().count(), 3, "exactly what it was told, no more");
            }
            other => panic!("a Standard burst's closing read reads chains; got {other:?}"),
        }
        let _ = engine.cancel_all_probes();
    }

    /// Start a burst at `watch`, at rest, on `trigger`, and take its closing read: where the read
    /// rooted and the chains it read.
    fn closing_read(
        engine: &mut Engine, watch: WatchId, trigger: &EntryNote,
    ) -> (EntryPath, Vec<Arc<Path>>) {
        let (now, mut out) = (Instant::now(), StepOutput::default());
        engine.note(watch, trigger, NoteOrigin::Event, now, &mut out);
        let mut probe_out = StepOutput::default();
        engine.transition_to_verifying(watch, Reach::Close, now, &mut probe_out);
        let read = match &probe_requests(&probe_out).next().expect("a probe emitted").read {
            ProbeRead::Subtree(SubtreeWalk {
                root,
                obligation: ProofObligation::Chains(chains),
                ..
            }) => (root.clone(), chains.iter().map(Arc::clone).collect()),
            other => panic!("a closing read over chains; got {other:?}"),
        };
        let _ = engine.cancel_all_probes();
        read
    }

    /// What a walk covered, and what its commit showed that no event announced, are owed every later
    /// closing read: a burst told `a`'s listing moved, whose closing read read it and found `f` in
    /// it grown unannounced, and then told `b`, reads all three at its next close, rooted at the
    /// common ancestor of all that is owed — not at `b` alone.
    #[test]
    fn a_closing_read_reads_again_all_that_is_owed() {
        let grown = |size| {
            let fs_id = FsIdentity::synthetic(1, 0);
            let leaf = LeafEntry::synthetic(EntryKind::File, size, UNIX_EPOCH, fs_id);
            dir_snapshot_nested(&[("f", ChildEntry::Leaf(leaf))])
        };
        let view =
            dir_snapshot_nested(&[("a", covered(grown(0))), ("b", covered(dir_snapshot(&[])))]);
        let (mut engine, watch, _, slots) =
            engine_listing(SubtreeScan::builder().build(), view, &["a", "a/f", "b"]);
        let [path_a, path_f, path_b] = [0, 1, 2].map(|slot| rpath(&engine, slots[slot]));
        let (now, mut out) = (Instant::now(), StepOutput::default());
        let told = |path: &Arc<Path>| EntryNote::Listing(Arc::clone(path));
        engine.note(watch, &told(&path_a), NoteOrigin::Event, now, &mut out);
        engine.transition_to_verifying(watch, Reach::Close, now, &mut out);
        let _ = crate::testkit::answer_probe(&mut engine, watch, proven(grown(5)), now);
        engine.note(watch, &told(&path_b), NoteOrigin::Event, now, &mut out);

        let mut probe_out = StepOutput::default();
        engine.transition_to_verifying(watch, Reach::Close, now, &mut probe_out);
        match &probe_requests(&probe_out).next().expect("a probe emitted").read {
            ProbeRead::Subtree(SubtreeWalk {
                root,
                obligation: ProofObligation::Chains(chains),
                ..
            }) => {
                assert_eq!(*root, EntryPath::BASE, "rooted where a and b meet");
                let read: Vec<&Path> = chains.iter().map(AsRef::as_ref).collect();
                assert_eq!(
                    read,
                    [&*path_a, &*path_f, &*path_b],
                    "a, which the read covered, and f, which it found grown unannounced"
                );
            }
            other => panic!("a closing read over chains; got {other:?}"),
        }
        let _ = engine.cancel_all_probes();
    }

    /// An entry on a slot the Tree holds unbound — a watch the sensor refused, or one that left with
    /// its object — has no watch to speak for it, so every closing read reads it; one whose watch
    /// is bound is left to the watch. Here `b`'s is bound, and then left with its object.
    #[test]
    fn a_closing_read_reads_every_unbound_slot_of_its_view() {
        for left in [false, true] {
            let (mut engine, watch, _, a, b) = engine_with_two_children();
            let (path_a, path_b) = (rpath(&engine, a), rpath(&engine, b));
            engine.tree.bind(b, ResourceKind::Dir);
            if left {
                let _ = engine.tree.depart(b);
            }

            let read = closing_read(&mut engine, watch, &EntryNote::Listing(Arc::clone(&path_a)));

            let expected = if left {
                (EntryPath::BASE, vec![path_a, path_b])
            } else {
                (entry_path("a"), vec![path_a])
            };
            assert_eq!(read, expected, "b's object left: {left}");
        }
    }

    #[test]
    fn transition_to_verifying_standard_uses_lowest_common_ancestor() {
        let (mut engine, watch, _, a, b) = engine_with_two_children();
        let (path_a, path_b) = (rpath(&engine, a), rpath(&engine, b));
        let now = Instant::now();
        // Standard burst told two siblings → component-LCA of `/root/a` + `/root/b` is `/root`,
        // resolving to the anchor.
        let mut out = StepOutput::default();
        engine.note(
            watch,
            &EntryNote::Listing(Arc::clone(&path_a)),
            NoteOrigin::Event,
            now,
            &mut out,
        );
        engine.note(
            watch,
            &EntryNote::Listing(Arc::clone(&path_b)),
            NoteOrigin::Event,
            now,
            &mut out,
        );

        let mut probe_out = StepOutput::default();
        engine.transition_to_verifying(watch, Reach::Close, now, &mut probe_out);

        let request = probe_requests(&probe_out).next().expect("Standard probe emitted");
        let ProbeRead::Subtree(SubtreeWalk { root, obligation, .. }) = &request.read else {
            panic!("Standard burst on Dir-anchored watch must emit a walk; got {request:?}");
        };
        assert_eq!(*root, EntryPath::BASE, "sibling component-LCA resolves to the anchor");
        let ProofObligation::Chains(chains) = obligation else {
            panic!("Standard burst obligation must be Chains; got {obligation:?}");
        };
        assert_eq!(chains.iter().count(), 2);
        let _ = engine.cancel_all_probes();
    }

    #[test]
    fn a_closing_read_on_a_mask_missing_a_class_reads_the_whole_subtree() {
        // A mask that misses a class of the subtree's proof leaves no watch to speak for the whole
        // subtree: every closing read roots at the anchor and reads it whole, though the burst was
        // told of one deep child. Both halves are needed — `Chains` alone takes every off-chain frame
        // whose mtime held from the view unread, and a root below the anchor leaves what lies outside
        // it unread. (The control that hears both classes reads chains:
        // `transition_to_verifying_standard_uses_lowest_common_ancestor`.)
        let (mut engine, watch, _, a, _b) = engine_with_two_children_masked(NO_EVENTS);
        let path_a = rpath(&engine, a);
        let now = Instant::now();
        let mut out = StepOutput::default();
        engine.note(
            watch,
            &EntryNote::Listing(Arc::clone(&path_a)),
            NoteOrigin::Event,
            now,
            &mut out,
        );

        let mut probe_out = StepOutput::default();
        engine.transition_to_verifying(watch, Reach::Close, now, &mut probe_out);

        let request = probe_requests(&probe_out).next().expect("Standard probe emitted");
        let ProbeRead::Subtree(SubtreeWalk { root, obligation, .. }) = &request.read else {
            panic!("expected a walk; got {request:?}");
        };
        assert_eq!(*root, EntryPath::BASE, "rooted at the anchor, not at what was told");
        assert!(
            matches!(obligation, ProofObligation::WholeSubtree),
            "the whole subtree, no frame taken from the view unread; got {obligation:?}",
        );
        let _ = engine.cancel_all_probes();
    }

    /// Where a walk roots over what it is sent to read, and what it reads afresh there, over a watch
    /// each test builds: paths root at the deepest directory on the way to their component-LCA that
    /// the watch's view lists as read, the view read alone, and are read as chains; a file anchor,
    /// or the whole subtree owed, roots at the anchor and reads it whole; nothing to read is no walk.
    mod walk {
        use crate::burst::walk;
        use crate::model::{PathScope, TreeSnapshot, Watch};
        use crate::testkit::{anchor_request, path_scope};
        use specter_core::testkit::{
            covered, denied, dir_snapshot, dir_snapshot_nested, entry_path,
        };
        use specter_core::{
            ClassSet, DirSnapshot, EntryKind, EntryPath, ProofObligation, ResourceId, ResourceKind,
            SubtreeScan, WatchRequest,
        };
        use std::num::NonZeroU32;
        use std::sync::Arc;

        /// A watch on `/root` under `scan` whose view is `snapshot`, at a slot no Tree holds: the
        /// rule reads the view and the watch's path alone.
        fn watch_listing(scan: SubtreeScan, snapshot: Arc<DirSnapshot>) -> Watch {
            let request = WatchRequest {
                scan,
                events: ClassSet::SUBTREE_CHANGES,
                ..anchor_request("w", "/root")
            };
            let mut watch = Watch::requested(ResourceId::default(), &request);
            let _ = watch.hold_anchor(ResourceKind::Dir);
            watch.install_view(TreeSnapshot::Dir(snapshot));
            watch
        }

        /// [`watch_listing`] of the two read directories `a` and `b`.
        fn watch_with_two_children() -> Watch {
            let view = dir_snapshot_nested(&[
                ("a", covered(dir_snapshot(&[]))),
                ("b", covered(dir_snapshot(&[]))),
            ]);
            watch_listing(SubtreeScan::builder().build(), view)
        }

        /// A watch that holds the file `/parentdir/main.rs` as its anchor.
        fn watch_with_file_anchor() -> Watch {
            let one_level = SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build();
            let request = WatchRequest {
                scan: one_level,
                events: ClassSet::SUBTREE_CHANGES,
                ..anchor_request("w", "/parentdir/main.rs")
            };
            let mut watch = Watch::requested(ResourceId::default(), &request);
            let _ = watch.hold_anchor(ResourceKind::File);
            watch
        }

        /// Where a walk over `paths` roots for `watch`.
        fn root_of(watch: &Watch, paths: &[&str]) -> EntryPath {
            walk(watch, path_scope(paths)).expect("paths to read").0
        }

        #[test]
        fn over_no_paths_is_no_walk() {
            // Nothing to read is no walk, asked before the listing: a file anchor, which holds none,
            // takes no read for an empty one either.
            assert!(walk(&watch_with_two_children(), PathScope::default()).is_none());
            assert!(walk(&watch_with_file_anchor(), PathScope::default()).is_none());
        }

        #[test]
        fn one_path_at_the_anchor_roots_at_the_anchor() {
            // One path equal to the anchor: the lone-path LCA is the anchor itself, and the descent
            // never leaves it.
            let watch = watch_with_two_children();
            assert_eq!(root_of(&watch, &["/root"]), EntryPath::BASE);
        }

        #[test]
        fn one_deep_path_roots_at_itself() {
            // One path at a deeper directory the listing holds as read: the lone-path LCA is that
            // path, and the descent reaches it.
            let watch = watch_with_two_children();
            assert_eq!(root_of(&watch, &["/root/a"]), entry_path("a"));
        }

        #[test]
        fn a_lone_file_roots_at_its_parent_dir() {
            // The dominant single-file-edit case: the lone path is a File leaf, so its component-LCA
            // is the file itself. The listing holds it as a leaf, not as a directory it read, so
            // the descent stops at the directory that lists it. A walk reads directories — a
            // File-rooted walk is misread downstream as the anchor's removal.
            let watch = watch_listing(
                SubtreeScan::builder().build(),
                dir_snapshot(&[("f", EntryKind::File, 1)]),
            );
            assert_eq!(
                root_of(&watch, &["/root/f"]),
                EntryPath::BASE,
                "a lone File leaf roots the walk at the directory that lists it, not at the file",
            );
        }

        #[test]
        fn two_siblings_root_at_their_parent() {
            // Two sibling paths: their component-LCA is the parent (`/root` here), the anchor.
            let watch = watch_with_two_children();
            assert_eq!(root_of(&watch, &["/root/a", "/root/b"]), EntryPath::BASE);
        }

        #[test]
        fn roots_at_a_shared_intermediate_ancestor() {
            // Two leaves under disjoint depth-3 branches share a depth-2 ancestor (`l2`). The
            // component-LCA of their paths is `/root/l1/l2`, a directory the listing holds as read;
            // the descent reaches it — not collapsing to the anchor and not returning either leaf.
            let watch = watch_listing(
                SubtreeScan::builder().build(),
                dir_snapshot_nested(&[(
                    "l1",
                    covered(dir_snapshot_nested(&[(
                        "l2",
                        covered(dir_snapshot_nested(&[
                            ("a", covered(dir_snapshot(&[("x", EntryKind::File, 1)]))),
                            ("b", covered(dir_snapshot(&[("y", EntryKind::File, 2)]))),
                        ])),
                    )])),
                )]),
            );
            assert_eq!(
                root_of(&watch, &["/root/l1/l2/a/x", "/root/l1/l2/b/y"]),
                entry_path("l1/l2"),
                "component-LCA of leaves under a and b is l2",
            );
        }

        #[test]
        fn a_boundary_roots_at_its_parent_dir() {
            // max_depth = 2: the walker admits the depth-2 Dir `l2` but does not descend into it,
            // so the listing holds it as a boundary (`Uncovered`); an exempt identity event (`rm`
            // of the dir, observed through co-located demand) can still name it. The descent stops
            // above it, at `l1`, whose read observes the boundary's identity. Rooted at `l2` the
            // commit's splice — unable to look `l2` up as a read directory — would refuse.
            let watch = watch_listing(
                SubtreeScan::builder().max_depth(NonZeroU32::new(2)).build(),
                dir_snapshot_nested(&[("l1", covered(dir_snapshot(&[("l2", EntryKind::Dir, 2)])))]),
            );
            assert_eq!(
                root_of(&watch, &["/root/l1/l2"]),
                entry_path("l1"),
                "a boundary Dir roots the walk at the directory that lists it",
            );
        }

        #[test]
        fn a_mount_root_roots_at_its_parent_dir() {
            // A mount inside a recursive subtree watch. The shape descends into `mnt` (no depth
            // bound) and the engine, whose Tree slots carry no device, watches it, so the mount's
            // own churn names it; but the walker stopped at the device boundary and listed it
            // `Uncovered`. The descent reads the listing, not the shape: it stops at the anchor,
            // which lists `mnt`. A walk rooted at `mnt` would carry no prior and could not graft.
            let watch = watch_listing(
                SubtreeScan::builder().build(),
                dir_snapshot(&[("mnt", EntryKind::Dir, 1)]),
            );
            assert_eq!(
                root_of(&watch, &["/root/mnt"]),
                EntryPath::BASE,
                "a mount root roots the walk at the directory that lists it",
            );
        }

        #[test]
        fn an_unlisted_path_roots_at_the_nearest_listed_dir() {
            // `a/c` is a path this watch's listing does not hold: another watch anchored inside the
            // subtree holds a slot there, and an event at it reaches this watch by scope. The descent
            // stops at `a`, the deepest directory the listing holds on the way: rooted at `c` the
            // walk would carry no prior, and the splice could not find `c` in the listing it splices
            // into.
            let watch = watch_listing(
                SubtreeScan::builder().build(),
                dir_snapshot_nested(&[("a", covered(dir_snapshot(&[])))]),
            );
            assert_eq!(
                root_of(&watch, &["/root/a/c"]),
                entry_path("a"),
                "an unlisted path roots the walk at the nearest directory the listing holds",
            );
        }

        #[test]
        fn a_denied_dir_roots_at_its_parent_dir() {
            // The listing holds `a` denied — the walk could not read it — while another watch
            // anchored beneath it holds slots there and an event at them reaches this watch by scope.
            // The descent stops at the anchor, which lists `a`: a walk rooted at `a` would have no
            // prior to stand on.
            let watch = watch_listing(
                SubtreeScan::builder().build(),
                dir_snapshot_nested(&[("a", denied(1))]),
            );
            assert_eq!(
                root_of(&watch, &["/root/a/x"]),
                EntryPath::BASE,
                "a denied directory roots the walk at the directory that lists it",
            );
        }

        #[test]
        fn the_whole_subtree_or_no_listing_reads_the_anchor_whole() {
            // A file anchor is the whole of what it reads: kqueue per-file FDs surface events at
            // the file directly, and rooting past it would route the probe outside the watch's
            // coverage. The whole subtree owed reads the anchor whole, whatever paths a directory
            // anchor names, and so does a walk over no view, which has nothing to root at or skip
            // against.
            let file = watch_with_file_anchor();
            for read in [path_scope(&["/parentdir/main.rs"]), PathScope::Whole] {
                assert!(matches!(
                    walk(&file, read),
                    Some((root, ProofObligation::WholeSubtree)) if root.is_base(),
                ));
            }

            let mut watch = watch_with_two_children();
            assert!(matches!(
                walk(&watch, PathScope::Whole),
                Some((root, ProofObligation::WholeSubtree)) if root.is_base(),
            ));
            let _ = watch.hold_anchor(ResourceKind::Dir);
            let paths = path_scope(&["/root/a"]);
            assert!(
                matches!(
                    walk(&watch, paths),
                    Some((root, ProofObligation::WholeSubtree)) if root.is_base(),
                ),
                "over another object, nothing of it read",
            );
        }
    }
}
