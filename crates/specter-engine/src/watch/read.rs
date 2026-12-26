//! What a watch reads: what it is told for its next read, by an event, a bind of an entry or an
//! overflow, what falls due, each read it sends and what that takes, and the rule a walk's root is
//! chosen by.

use crate::claim::SlotNews;
use crate::coverage::CoverageClass;
use crate::tree::{ClaimKey, Tree};
use crate::watch::state::{
    AnchorState, EntryNote, HeldAnchor, NoteOrigin, PathScope, Reach, ViewVerdict,
};
use crate::watch::turn::Turn;
use crate::watch::{Seat, WatchState};
use specter_core::{
    ClassSet, Diagnostic, DirSnapshot, EntryPath, EntryStat, FsEvent, NonEmptyPathSet,
    ProofObligation, ResourceId, ResourceKind, WatchId, WindowOrigin, WindowTrigger,
};
use std::path::Path;
use std::sync::Arc;

/// What a watch's view holds that no kernel watch speaks for ([`Seat::unwatched_entries`]): the
/// classes no kernel watch speaks for at any entry, and the entries whose own watch the Tree holds
/// unbound.
#[derive(Debug)]
pub(super) struct UnwatchedEntries<I> {
    /// The classes of the shape's proof object ([`specter_core::ScanConfig::proof_classes`]) the
    /// mask does not announce: none where a watch speaks for each entry it is on. In each it holds,
    /// no watch speaks for any entry — every leaf, without `content`; every listing, without
    /// `structure`.
    pub(super) unannounced: ClassSet,
    /// The paths of the view's entries on slots the Tree holds unbound — a watch the sensor refused,
    /// or one that left with its object — scanned as they are read: every unbound slot of the Tree,
    /// another watch's among them, is tested for this watch's claim.
    pub(super) entries: I,
}

impl<'a, I: Iterator<Item = &'a Arc<Path>>> UnwatchedEntries<I> {
    /// What a read takes of it: the whole subtree where the mask leaves a class unannounced, which
    /// holds every entry, so the entries are never scanned there; each entry's path otherwise.
    pub(super) fn into_scope(self) -> PathScope {
        if self.unannounced.is_empty() {
            PathScope::Paths(self.entries.cloned().collect())
        } else {
            PathScope::Whole
        }
    }
}

impl Seat {
    /// What the view of its watch, numbered `id`, holds that no kernel watch speaks for. Every
    /// closing read reads it, so an entry no event can name is quiet on two reads that bracket the
    /// window: the view before it, and the closing read at its end. The read after a run reads it
    /// too: no event names what such an entry did while the command ran.
    #[must_use]
    pub(super) fn unwatched_entries<'t>(
        &self, id: WatchId, tree: &'t Tree,
    ) -> UnwatchedEntries<impl Iterator<Item = &'t Arc<Path>>> {
        let key = ClaimKey::Descendant(id);
        UnwatchedEntries {
            unannounced: self.scan_config.proof_classes() - self.events,
            entries: tree.unbound().filter_map(move |slot| {
                let resource = tree.get(slot)?;
                resource.claims().contains_key(&key).then_some(resource.path())
            }),
        }
    }
}

impl WatchState {
    /// The kernel says `event` of the object of `kind` at `path`, the watch's anchor or an entry
    /// its scan covers as `coverage`. It is told for the watch's next read ([`HeldAnchor::note`]),
    /// but for:
    ///
    /// - its anchor's own departure, which no mask opts out of: that has put the hold in doubt
    ///   already ([`crate::Engine::depart`]);
    /// - an event in no class its mask holds, at its anchor as below it, which it drops
    ///   ([`Diagnostic::EventClassDropped`]);
    /// - a change in a boundary ([`CoverageClass::Boundary`]), which it drops too
    ///   ([`Diagnostic::EventOutsideProofObject`]): the proof object holds nothing such a change
    ///   moves, so a burst opened on one could only conclude on its baseline. A departure there moves
    ///   what it holds, and is told.
    ///
    /// An event it does not drop is said absorbed ([`Diagnostic::EventAbsorbedByRun`]) where its
    /// run absorbs it ([`HeldAnchor::absorbs`]).
    pub(crate) fn on_event(
        &mut self, path: &Arc<Path>, kind: ResourceKind, event: FsEvent, coverage: CoverageClass,
        turn: &mut Turn<'_>,
    ) {
        let AnchorState::Held(held) = &mut self.anchor else {
            debug_assert!(false, "on_event: no anchor held (watch = {:?})", turn.id());
            return;
        };
        // A departure is in the class of what it moves, as [`ClassSet`] has it: a directory's place
        // in its parent, a file's identity.
        let classes = match (event, kind) {
            (FsEvent::Changed(classes), _) => classes,
            (FsEvent::Gone(_), ResourceKind::Dir) => ClassSet::STRUCTURE,
            (FsEvent::Gone(_), ResourceKind::File) => ClassSet::CONTENT,
        };
        match (event, coverage) {
            // Its anchor's own, told already, is no drop: its run may absorb it.
            (FsEvent::Gone(_), _) if *path == turn.seat().path => {}
            // A slot two claims share reports the classes either registered.
            _ if !turn.seat().events.intersects(classes) => {
                return turn.say(Diagnostic::EventClassDropped {
                    watch: turn.reference(),
                    path: Arc::clone(path).into(),
                    event,
                });
            }
            (FsEvent::Changed(_), CoverageClass::Boundary) => {
                return turn.say(Diagnostic::EventOutsideProofObject {
                    watch: turn.reference(),
                    path: Arc::clone(path).into(),
                    event,
                });
            }
            (FsEvent::Changed(_), CoverageClass::Interior) | (FsEvent::Gone(_), _) => {
                held.note(&EntryNote::new(Arc::clone(path), event), NoteOrigin::Event, turn);
            }
        }
        if held.absorbs() {
            turn.say(Diagnostic::EventAbsorbedByRun {
                watch: turn.reference(),
                path: Arc::clone(path).into(),
                event,
            });
        }
    }

    /// `news` of the watch of `entry`, an entry of its view, which answers the watch's own ask or
    /// another's, as `origin` says ([`crate::Engine::tell`]). Where the view does not hold the entry
    /// as the ask found it, that is said ([`Diagnostic::BoundNotAsRead`]), and noted for the next
    /// read as an event is ([`HeldAnchor::note`]), whatever the mask: the entry's watch was asked
    /// for, and a view that is not the disk with nothing stepped for it is the claim's own falsifier.
    pub(crate) fn on_entry_news(
        &mut self, entry: ResourceId, news: SlotNews, origin: NoteOrigin, turn: &mut Turn<'_>,
    ) {
        let AnchorState::Held(held) = &mut self.anchor else {
            debug_assert!(false, "on_entry_news: no anchor held (watch = {:?})", turn.id());
            return;
        };
        let Some(path) = turn.path_of(entry) else {
            return;
        };
        let note = match (news, origin) {
            // A watch that stood vouches for every read but one taken before the entry's own claim
            // asked; one placed anew, for none.
            (SlotNews::Kept(bound), NoteOrigin::Own) | (SlotNews::Placed(bound), _) => held
                .compare(entry, bound, turn)
                .and_then(|verdict| EntryNote::from_verdict(&path, verdict)),
            (SlotNews::Vanished, _) => Some(EntryNote::Gone(Arc::clone(&path))),
            // A refused entry stays in the view, unwatched, and every closing read reads it
            // ([`Seat::unwatched_entries`]). A departure is told by the event that says it, which
            // the kernel still owes where a look found it.
            (SlotNews::Kept(_) | SlotNews::Refused(_) | SlotNews::Departed, _) => return,
        };
        if let Some(note) = note {
            turn.say(Diagnostic::BoundNotAsRead { watch: turn.reference(), path: path.into() });
            held.note(&note, origin, turn);
        }
    }

    /// The sensor lost word of its tree, and nothing the watch read before the loss stands:
    ///
    /// - **In a burst past its conclusion** ([`HeldAnchor::has_concluded`]) — it keeps its place
    ///   and owes the whole subtree ([`HeldAnchor::owe_whole`]). A draining burst holds its fire
    ///   back until nothing holds it, and the closing read its release takes reads the whole subtree.
    ///   A rebase in flight may have read before the loss, so the burst it restarts reads the whole
    ///   subtree. A run in flight takes the loss in ([`HeldAnchor::absorb_whole`]): an overflow is
    ///   told by the drain its notes were lost to, so one told while the command runs lost only what
    ///   was said under it, and the read after the run takes the whole subtree, the read an overflow
    ///   asks for.
    /// - **At rest, or in a burst still proving its quiet** — it reads the whole subtree at once
    ///   ([`HeldAnchor::read_whole_subtree`]), an overflow asking it for no quiet: a burst that
    ///   stands waits its settle out whole. What a watch at rest owes does ask, at no one entry: it
    ///   testifies to a change no run answered, and nothing the overflow lost would announce the
    ///   next there.
    /// - **Without its anchor** — it has nothing to read: it looks down its path again in the step's
    ///   round, once the asks are answered, so a note the overflow lost of the directory it stands
    ///   on cannot leave it waiting for a name that is there.
    pub(crate) fn on_overflow(&mut self, turn: &mut Turn<'_>) {
        match &mut self.anchor {
            AnchorState::Held(held) if held.awaits_run() => held.absorb_whole(Some(turn.now())),
            AnchorState::Held(held) if held.has_concluded() => held.owe_whole(turn.now()),
            AnchorState::Held(held) => {
                let asked = (held.burst().is_none() && !held.debt().is_empty())
                    .then_some(WindowOrigin { by: WindowTrigger::Event, path: None });
                held.read_whole_subtree(asked, turn);
            }
            AnchorState::Pending(_) => turn.look_again(),
        }
    }

    /// What its burst is due at has fallen: it is taken ([`HeldAnchor::take_due`]), and the read
    /// the burst takes now is sent.
    pub(crate) fn on_due(&mut self, turn: &mut Turn<'_>) {
        let AnchorState::Held(held) = &mut self.anchor else {
            debug_assert!(false, "on_due: no anchor held (watch = {:?})", turn.id());
            return;
        };
        if let Some(reach) = held.take_due(turn.spec()) {
            held.send_read(reach, turn);
        }
    }

    /// Its burst, which drained, is held back no more, and reads on ([`HeldAnchor::read_on`]).
    pub(crate) fn read_on(&mut self, turn: &mut Turn<'_>) {
        let AnchorState::Held(held) = &mut self.anchor else {
            debug_assert!(false, "read_on: no anchor held (watch = {:?})", turn.id());
            return;
        };
        held.read_on(turn);
    }
}

impl HeldAnchor {
    /// `note` is told to the watch, from `origin`, for its next read ([`Self::take_note`]). At rest
    /// over nothing read, its first read given up, it has no view for a look to stand on: it reads
    /// the whole subtree at once, asked for quiet where the note says ([`Self::read_whole_subtree`]).
    pub(super) fn note(&mut self, note: &EntryNote, origin: NoteOrigin, turn: &mut Turn<'_>) {
        if self.burst().is_none() && self.view().is_none() {
            self.read_whole_subtree(Some(note.into()), turn);
        } else {
            self.take_note(note, origin, turn.now(), turn.spec());
        }
    }

    /// How `bound`, a bind's stat of what is at `resource`, the anchor or an entry of the view,
    /// stands against the view's read of it ([`crate::watch::state::TreeSnapshot::compare`]). `None`
    /// where the view holds none, as where nothing at the anchor is read.
    #[must_use]
    pub(super) fn compare(
        &self, resource: ResourceId, bound: EntryStat, turn: &Turn<'_>,
    ) -> Option<ViewVerdict> {
        let names = turn.tree().names_between(turn.seat().anchor, resource)?;
        self.view()?.compare(&names, bound)
    }

    /// Nothing read vouches for the tree — none of it is read, an overflow lost word of it, or it
    /// is a dynamic watch's, whose paths an operator asks after ([`WatchState::on_look_again`]) —
    /// so the watch reads the whole subtree at once, and at every later closing read
    /// ([`Self::renew_burst`]): silence before that read proves nothing, so a `settle` spent waiting
    /// for it is a wait no reader needs. `asked` is what asks for quiet, where anything does.
    ///
    /// The deadline bounds that read as it bounds the window: reached while the read is in flight
    /// (a slow disk, NFS), its answer is the burst's last, and a run it forces is told by what opened
    /// the window.
    pub(super) fn read_whole_subtree(&mut self, asked: Option<WindowOrigin>, turn: &mut Turn<'_>) {
        self.renew_burst(asked, turn.now(), turn.spec());
        // The read goes at once, over the rest the burst was born to or was in, and in place of a
        // walk in flight, which may have read before the loss, or another tree. That one is not
        // cancelled: the prober expects one answer an owner, the last one asked for.
        self.send_read(Reach::Close, turn);
    }

    /// The burst before its fire reads on: it rests for the read it takes next, or, its bound
    /// reached, sends its closing read at once ([`Self::rest_burst`]).
    pub(super) fn read_on(&mut self, turn: &mut Turn<'_>) {
        if let Some(reach) = self.rest_burst(turn.spec()) {
            self.send_read(reach, turn);
        }
    }

    /// The burst before its fire sends a read of `reach`, in place of any walk in flight: what it
    /// takes ([`Self::take_read`]) is asked of the prober ([`Turn::send_walk`]), and its answer
    /// waited for ([`Self::wait_for_read`]).
    fn send_read(&mut self, reach: Reach, turn: &mut Turn<'_>) {
        // Had of the burst before the prober is asked, which takes a walk in place of its owner's
        // last: one sent past a fire would lose the read that burst waits for.
        if let Some(read) = self.take_read(reach, || turn.unwatched())
            && let Some(walk) = turn.send_walk(self, read)
        {
            self.wait_for_read(reach, walk);
        }
    }

    /// The run is over, and its one read is sent at once, with no event to wait a settle on: what
    /// the run left to read ([`Self::take_rebase`]), rooted as a closing read is ([`walk`]), for at
    /// the anchor a run that wrote one file at depth would list every level above it at each exit.
    /// Where the run left nothing to read the burst ends there ([`Self::end_burst`]), another born
    /// on what the fire's own binds found.
    ///
    /// It is sent again where its walk says nothing of what the run left: for the listing that held
    /// a root found gone, and, from a root below an anchor found replaced, for the whole subtree.
    pub(super) fn read_after_run(&mut self, turn: &mut Turn<'_>) {
        let Some(read) = self.take_rebase(|| turn.unwatched()) else {
            return;
        };
        match turn.send_walk(self, read) {
            Some(walk) => self.wait_for_rebase(walk),
            None => self.end_burst(turn.now(), turn.spec()),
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
/// two cannot diverge — on either side of the fire ([`Turn::send_walk`]), over `view`, the listing
/// a watch's view holds of its anchor, the directory at `base`; `None` where `read` holds nothing:
///
/// - The whole subtree owed → the anchor, `Whole`.
/// - Nothing to read → `None`, before the listing is asked for: a file anchor's empty read is no
///   read.
/// - No listing to stand on → the anchor, `Whole`. A file anchor's view is a leaf: kqueue per-file
///   FDs surface events at the file directly, and the walker's
///   [`specter_core::ProbeRead::AnchorFile`] arm lstat's it, the whole of what the anchor is. A walk
///   sent over no view — a Seed's, before its first fully read answer — has nothing to root at or
///   to skip against, so it reads the whole subtree, and says so.
/// - Paths → their chains, rooted at the deepest directory on the way to their component-LCA that
///   the view lists as read ([`listed_ancestor`]); an LCA not under `base` starts no descent.
///   Graftability is read where it is defined: the response splices into the view at the root, which
///   takes a read listing at every hop, and the emission ships the root's own listing as the walk's
///   prior. The descent moves the root only up from the LCA, so no chain is clipped.
pub(super) fn walk(
    view: Option<&Arc<DirSnapshot>>, base: &Path, read: PathScope,
) -> Option<(EntryPath, ProofObligation)> {
    let PathScope::Paths(paths) = read else {
        return Some((EntryPath::BASE, ProofObligation::Whole));
    };
    let chains = NonEmptyPathSet::new(paths.into())?;
    Some(match view {
        Some(listing) => (
            chains
                .lowest_common_ancestor()
                .strip_prefix(base)
                .map_or(EntryPath::BASE, |below| listed_ancestor(listing, below)),
            ProofObligation::Chains(chains),
        ),
        None => (EntryPath::BASE, ProofObligation::Whole),
    })
}

#[cfg(test)]
mod tests {
    /// The classes a mask leaves unannounced ([`Seat::unwatched_entries`]), by the shape's proof.
    mod unannounced {
        use crate::testkit::{anchor_request, discovery_request};
        use crate::tree::Tree;
        use crate::watch::Watch;
        use specter_core::{ClassSet, ResourceId, WatchId, WatchRequest};

        /// What no kernel watch speaks for at any entry of the tree of the watch `request` founds.
        fn unannounced(request: &WatchRequest) -> ClassSet {
            let seat = Watch::requested(ResourceId::default(), request).seat;
            seat.unwatched_entries(WatchId::default(), &Tree::default()).unannounced
        }

        /// Over a subtree, what [`ClassSet::SUBTREE_CHANGES`] holds beyond the mask: `metadata` is
        /// no class of the proof.
        #[test]
        fn is_what_a_subtrees_proof_holds_beyond_the_mask() {
            let unannounced =
                |events| unannounced(&WatchRequest { events, ..anchor_request("w", "/w") });

            assert_eq!(unannounced(ClassSet::EMPTY), ClassSet::SUBTREE_CHANGES, "none announced");
            assert_eq!(
                unannounced(ClassSet::STRUCTURE),
                ClassSet::CONTENT,
                "without content, no watch speaks for a leaf",
            );
            assert_eq!(
                unannounced(ClassSet::CONTENT),
                ClassSet::STRUCTURE,
                "without structure, no watch speaks for a listing",
            );
            assert_eq!(unannounced(ClassSet::CONTENT | ClassSet::METADATA), ClassSet::STRUCTURE);
            assert_eq!(unannounced(ClassSet::STRUCTURE | ClassSet::METADATA), ClassSet::CONTENT);
            assert_eq!(unannounced(ClassSet::SUBTREE_CHANGES), ClassSet::EMPTY);
            let all = ClassSet::SUBTREE_CHANGES | ClassSet::METADATA;
            assert_eq!(unannounced(all), ClassSet::EMPTY);
        }

        /// A chain's proof object is its match set, whose changes are all `structure`: so the mask
        /// that leaves `content` unannounced on a subtree is a chain's whole mask, and every kernel
        /// watch on it speaks for the set.
        #[test]
        fn is_nothing_over_a_chain() {
            assert_eq!(unannounced(&discovery_request("disc", "/srv/*/log")), ClassSet::EMPTY);
        }
    }

    /// Where a walk roots over what it is sent to read, and what it reads afresh there, over the
    /// listing of `/root` each test builds: paths root at the deepest directory on the way to their
    /// component-LCA that the listing holds as read, and are read as chains; with no listing, or
    /// the whole subtree owed, a walk roots at the anchor and reads it whole; nothing to read is no
    /// walk.
    mod walk {
        use crate::watch::read::walk;
        use crate::watch::state::PathScope;
        use crate::watch::tests::path_scope;
        use specter_core::testkit::{
            covered, denied, dir_snapshot, dir_snapshot_nested, entry_path,
        };
        use specter_core::{DirSnapshot, EntryKind, EntryPath, ProofObligation};
        use std::path::Path;
        use std::sync::Arc;

        /// The listing of the two read directories `a` and `b`.
        fn two_dirs() -> Arc<DirSnapshot> {
            dir_snapshot_nested(&[
                ("a", covered(dir_snapshot(&[]))),
                ("b", covered(dir_snapshot(&[]))),
            ])
        }

        /// The walk sent to read `read` over `view`, a listing of `/root`, or none.
        fn walk_over(
            view: Option<&Arc<DirSnapshot>>, read: PathScope,
        ) -> Option<(EntryPath, ProofObligation)> {
            walk(view, Path::new("/root"), read)
        }

        /// Where a walk over `paths` roots, under `view`.
        fn root_of(view: &Arc<DirSnapshot>, paths: &[&str]) -> EntryPath {
            walk_over(Some(view), path_scope(paths)).expect("paths to read").0
        }

        #[test]
        fn over_no_paths_is_no_walk() {
            // Nothing to read is no walk, asked before the listing: a file anchor, which holds none,
            // takes no read for an empty one either.
            assert!(walk_over(Some(&two_dirs()), PathScope::default()).is_none());
            assert!(walk_over(None, PathScope::default()).is_none());
        }

        #[test]
        fn one_path_at_the_anchor_roots_at_the_anchor() {
            // One path equal to the anchor: the lone-path LCA is the anchor itself, and the descent
            // never leaves it.
            assert_eq!(root_of(&two_dirs(), &["/root"]), EntryPath::BASE);
        }

        #[test]
        fn one_deep_path_roots_at_itself() {
            // One path at a deeper directory the listing holds as read: the lone-path LCA is that
            // path, and the descent reaches it.
            assert_eq!(root_of(&two_dirs(), &["/root/a"]), entry_path("a"));
        }

        #[test]
        fn a_lone_file_roots_at_its_parent_dir() {
            // The dominant single-file-edit case: the lone path is a File leaf, so its component-LCA
            // is the file itself. The listing holds it as a leaf, not as a directory it read, so
            // the descent stops at the directory that lists it. A walk reads directories — a
            // File-rooted walk is misread downstream as the anchor's removal.
            assert_eq!(
                root_of(&dir_snapshot(&[("f", EntryKind::File, 1)]), &["/root/f"]),
                EntryPath::BASE,
                "a lone File leaf roots the walk at the directory that lists it, not at the file",
            );
        }

        #[test]
        fn two_siblings_root_at_their_parent() {
            // Two sibling paths: their component-LCA is the parent (`/root` here), the anchor.
            assert_eq!(root_of(&two_dirs(), &["/root/a", "/root/b"]), EntryPath::BASE);
        }

        #[test]
        fn roots_at_a_shared_intermediate_ancestor() {
            // Two leaves under disjoint depth-3 branches share a depth-2 ancestor (`l2`). The
            // component-LCA of their paths is `/root/l1/l2`, a directory the listing holds as read;
            // the descent reaches it — not collapsing to the anchor and not returning either leaf.
            let view = dir_snapshot_nested(&[(
                "l1",
                covered(dir_snapshot_nested(&[(
                    "l2",
                    covered(dir_snapshot_nested(&[
                        ("a", covered(dir_snapshot(&[("x", EntryKind::File, 1)]))),
                        ("b", covered(dir_snapshot(&[("y", EntryKind::File, 2)]))),
                    ])),
                )])),
            )]);
            assert_eq!(
                root_of(&view, &["/root/l1/l2/a/x", "/root/l1/l2/b/y"]),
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
            let view =
                dir_snapshot_nested(&[("l1", covered(dir_snapshot(&[("l2", EntryKind::Dir, 2)])))]);
            assert_eq!(
                root_of(&view, &["/root/l1/l2"]),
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
            assert_eq!(
                root_of(&dir_snapshot(&[("mnt", EntryKind::Dir, 1)]), &["/root/mnt"]),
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
            assert_eq!(
                root_of(&two_dirs(), &["/root/a/c"]),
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
            assert_eq!(
                root_of(&dir_snapshot_nested(&[("a", denied(1))]), &["/root/a/x"]),
                EntryPath::BASE,
                "a denied directory roots the walk at the directory that lists it",
            );
        }

        #[test]
        fn the_whole_subtree_or_no_listing_reads_the_anchor_whole() {
            // The whole subtree owed reads the anchor whole, whatever its view lists; and so does a
            // walk with no listing to root at or to skip against: over a file anchor, which is the
            // whole of what it reads (kqueue per-file FDs surface events at the file directly, and
            // rooting past it would route the probe outside the watch's coverage), or over an object
            // none of which is read.
            let whole = |view, read| {
                matches!(
                    walk_over(view, read),
                    Some((root, ProofObligation::Whole)) if root.is_base()
                )
            };
            let view = two_dirs();
            assert!(whole(Some(&view), PathScope::Whole), "a listing, and all of it owed");
            assert!(whole(None, PathScope::Whole), "no listing, and all of it owed");
            assert!(whole(None, path_scope(&["/root/a"])), "no listing for the paths to root in");
        }
    }
}
