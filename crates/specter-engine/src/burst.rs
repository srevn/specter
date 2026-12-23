//! A burst's transitions, each gated, read and emitted here and written by the held anchor's edge
//! for it; and the rule a walk's root is chosen by.

use crate::Engine;
use crate::model::{
    ClaimKey, EntryNote, HeldAnchor, NoteOrigin, PathScope, Reach, Run, StableReason, Walk, Watch,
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
    /// [`crate::model::Watches::write_burst`]: that caller has proved the state, so a routing
    /// diagnostic there would be spurious, and an edge that finds no burst it is of writes nothing.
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

    /// Nothing `watch` read vouches for its tree — it has read none of it, or an overflow lost word
    /// of it — so it reads the whole subtree at once, and at every later closing read
    /// ([`HeldAnchor::renew_burst`]): silence before that read proves nothing, so a `settle` spent
    /// waiting for it is a wait no reader needs. A run that is awaited is no burst to renew: what
    /// would send one here waits for the read after it. `asked` is what asks for quiet, where
    /// anything does.
    ///
    /// The deadline bounds that read as it bounds the window: reached while the read is in flight
    /// (a slow disk, NFS), its answer is the burst's last, and a run it forces is told by what opened
    /// the window.
    pub(crate) fn read_whole_subtree(
        &mut self, watch: WatchId, asked: Option<WindowOrigin>, now: Instant, out: &mut StepOutput,
    ) {
        if !self.require(watch, BurstHelper::ReadWholeSubtree, out) {
            return;
        }
        self.watches.write_burst(watch, |held, spec| held.renew_burst(asked, now, spec));
        // The read goes at once, over the rest the burst was born to or was in, and in place of a
        // walk in flight, which may have read before the loss, or another tree. That one is not
        // cancelled: the prober expects one answer an owner, the last one asked for.
        self.transition_to_verifying(watch, Reach::Close, now, out);
    }

    /// `note` is told to `watch`, from `origin`, for its next read ([`HeldAnchor::note`]). At rest
    /// over nothing read, its first read given up, the watch has no view for a look to stand on: it
    /// reads the whole subtree at once, asked for quiet where the note says
    /// ([`Self::read_whole_subtree`]).
    ///
    /// A watch without its anchor is told nothing. An event's dispatch filters it at the source,
    /// and a bind compares a view, which a held anchor alone has: the gate says such a breach. Each
    /// caller narrates its own cause.
    pub(crate) fn note(
        &mut self, watch: WatchId, note: &EntryNote, origin: NoteOrigin, now: Instant,
        out: &mut StepOutput,
    ) {
        if !self.require(watch, BurstHelper::Note, out) {
            return;
        }
        if let Some(held) = self.watches.get(watch).and_then(Watch::held)
            && held.burst().is_none()
            && held.view().is_none()
        {
            self.read_whole_subtree(watch, Some(note.into()), now, out);
        } else {
            self.watches.write_burst(watch, |held, spec| held.note(note, origin, now, spec));
        }
    }

    /// The burst waits for no walk, and rests for the read it takes next ([`HeldAnchor::rest_burst`])
    /// until the instant that read is due: one already past is taken in the tick that rested it or
    /// the next, and nothing here reads the clock.
    pub(crate) fn transition_to_batching(&mut self, watch: WatchId, out: &mut StepOutput) {
        if !self.require(watch, BurstHelper::TransitionToBatching, out) {
            return;
        }
        self.watches.write_burst(watch, HeldAnchor::rest_burst);
    }

    /// `id`'s walk had cause to read each directory of `unread` and could not: each that is news to
    /// its burst is named ([`Diagnostic::QuiescenceUnreadable`],
    /// [`crate::model::ViewDebt::note_unread`]).
    pub(crate) fn name_unread(
        &mut self, id: WatchId, unread: Option<&NonEmptyPathSet>, out: &mut StepOutput,
    ) {
        // Taken before what the watch holds is lent, which holds the registry whole.
        let Some(reference) = self.watches.get(id).map(|watch| watch.reference(id)) else {
            return;
        };
        self.watches.write_burst(id, |held, _| {
            for dir in unread.into_iter().flat_map(NonEmptyPathSet::iter) {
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
    /// ([`HeldAnchor::send_read`]), and asked of the prober ([`Self::emit_owner_probe`]).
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

        self.watches.write_burst(id, |held, _| {
            held.send_read(reach, Walk { correlation: self.correlations.next(), root, sent: now });
        });
        self.emit_owner_probe(id, obligation, out);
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
        &mut self, watch: WatchId, run: Run, reason: &StableReason, out: &mut StepOutput,
    ) {
        if !self.require(watch, BurstHelper::TransitionToAwaiting, out) {
            return;
        }
        self.watches.write_burst(watch, |held, _| held.fire_burst(run, reason));
    }

    /// Phase: `Awaiting → Rebasing` — the run is over, at its last completion, and its one read is
    /// sent at `now` ([`HeldAnchor::send_rebase`]) and asked of the prober
    /// ([`Self::emit_owner_probe`]): the walk rooted at `root`, to read `obligation`
    /// ([`Self::rebase_walk`]).
    pub(crate) fn transition_to_rebasing(
        &mut self, watch: WatchId, root: EntryPath, obligation: ProofObligation, now: Instant,
        out: &mut StepOutput,
    ) {
        if !self.require(watch, BurstHelper::TransitionToRebasing, out) {
            return;
        }
        self.watches.write_burst(watch, |held, _| {
            held.send_rebase(Walk { correlation: self.correlations.next(), root, sent: now });
        });
        self.emit_owner_probe(watch, obligation, out);
    }

    /// Rest each draining watch ([`crate::model::Watches::draining`]) that nothing holds
    /// ([`crate::coverage::is_held`]): it rests for its reconfirm read, taken in this tick or the
    /// next where its window has closed already. The query is the judge, so a call where no hold
    /// dropped rests nothing; but it reads every watch for each that drains, which a step that
    /// dropped none is spared ([`StepOutput::hold_dropped`]).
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
    /// Either may drop a hold: a watch at rest holds no one, nor does a burst an `absorb` takes in
    /// ([`Watch::holds_ancestors`]). No claim is released or installed. The burst born rests for
    /// its first read, settle-debounced and deadline-bounded as any, so it cannot livelock.
    pub(crate) fn end_burst(&mut self, watch: WatchId, now: Instant, out: &mut StepOutput) {
        self.watches.write_burst(watch, |held, spec| held.end_burst(now, spec));
        out.hold_dropped = true;
    }

    /// The burst ends over a walk that read nothing into the view ([`HeldAnchor::abandon_burst`]),
    /// as [`Self::end_burst`] ends one.
    pub(crate) fn abandon_burst(&mut self, watch: WatchId, now: Instant, out: &mut StepOutput) {
        self.watches.write_burst(watch, |held, spec| held.abandon_burst(now, spec));
        out.hold_dropped = true;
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
    use crate::model::Reach;
    use crate::output::StepOutput;
    use crate::testkit::{Harness, anchor_request, watches};
    use specter_core::WatchId;
    use std::time::Instant;

    /// `w` on `/anchor`, an empty directory, at rest.
    fn engine_with_watch() -> (Engine, WatchId) {
        let mut harness = Harness::new(["/anchor/"]);
        harness.attach(anchor_request("w", "/anchor"));
        harness.read("w");
        let watch = harness.watch("w").id();
        (harness.into_engine(), watch)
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
