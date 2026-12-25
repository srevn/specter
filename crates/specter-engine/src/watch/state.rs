//! The values a watch moves through, and the edges that write them: what it knows of its anchor and
//! holds of it, the burst it is in, what its view is owed and measured against, and what it does as
//! its tree settles.
//!
//! An edge says what a write leaves. It names no step, no claim and no line: what is asked, claimed
//! or said of it is its caller's. So a rule here is tested over values, with no Tree and no engine.

mod anchor;
mod burst;
mod debt;
mod reaction;
mod snapshot;

pub(super) use anchor::{AnchorState, DescentState};
pub(crate) use anchor::{DescentFinding, HeldAnchor};
pub use burst::RunEnd;
pub(super) use burst::{
    ActiveBurst, AwaitVerdict, Deadline, PostFirePhase, PreFireBurst, PreFirePhase, Reach, Walk,
    WindowOpening,
};
pub(crate) use burst::{NoteOrigin, Run, StableReason};
pub(super) use debt::{EntryNote, PathScope, PathSet, ViewDebt};
pub use reaction::{AbsorbWindow, FireHistory};
pub(super) use reaction::{
    DISCOVERY_SETTLE, MintNarration, MintSpec, MintState, Reaction, SpawnState,
};
pub use snapshot::TreeSnapshot;
pub(super) use snapshot::{ViewVerdict, diff_tree};

use smallvec::smallvec;
use specter_core::{Diff, DirSnapshot, EntryRef, MintEntry, WindowOrigin, WindowTrigger};
use std::path::Path;
use std::sync::Arc;

/// What a burst's view is measured against.
///
/// The tree the last Ok run finished on, its own writes in, or the tree a pin found; a dynamic
/// watch's, which runs nothing, the tree as last read, by which a match is told to have stood or
/// appeared (`note_view`). The watch's, not the anchor's: an anchor's loss takes the view and leaves
/// it, so the anchor's return is measured against what it left.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Baseline {
    /// Never read: the watch attached over a tree that was there. Its first view is the baseline,
    /// so a view implies a baseline.
    Unset,
    /// The anchor was seen to appear: all its view holds is new.
    Absent,
    /// The tree the last Ok run, or pin, left, or a dynamic watch's last read.
    Snapshot(TreeSnapshot),
}

impl Baseline {
    /// Its listing, where it is a directory's.
    #[must_use]
    pub(super) const fn dir(&self) -> Option<&Arc<DirSnapshot>> {
        match self {
            Self::Snapshot(TreeSnapshot::Dir(listing)) => Some(listing),
            Self::Snapshot(TreeSnapshot::File(_)) | Self::Absent | Self::Unset => None,
        }
    }

    /// Whether it holds `view`, by hash, so that a burst over it owes no run. A view implies a
    /// baseline, a first one setting one never set ([`Self::note_first_view`]).
    #[must_use]
    fn holds(&self, view: &TreeSnapshot) -> bool {
        match self {
            Self::Unset => true,
            Self::Absent => false,
            Self::Snapshot(tree) => tree.hash() == view.hash(),
        }
    }

    /// What `view` shows over it: over a tree, [`diff_tree`]'s; over absence, every entry `view`
    /// holds, created.
    #[must_use]
    pub(super) fn diff(&self, view: &TreeSnapshot) -> Diff {
        match (self, view) {
            (Self::Snapshot(tree), view) => diff_tree(tree, view),
            (Self::Absent | Self::Unset, TreeSnapshot::Dir(listing)) => Diff::all_created(listing),
            (Self::Absent | Self::Unset, TreeSnapshot::File(leaf)) => {
                Diff { created: smallvec![EntryRef::at_anchor(leaf)], ..Diff::default() }
            }
        }
    }

    /// What asks for quiet where the watch sees what is at its anchor, the object at `path`, for
    /// the first time: the anchor's appearance, an event there, whether it appeared, returned or
    /// took the last one's name. `None` where the baseline was never set, its path never seen
    /// incomplete: what a watch attached over is never run on.
    #[must_use]
    pub(super) fn appearance(&self, path: &Arc<Path>) -> Option<WindowOrigin> {
        match self {
            Self::Unset => None,
            Self::Absent | Self::Snapshot(_) => {
                Some(WindowOrigin { by: WindowTrigger::Event, path: Some(Arc::clone(path).into()) })
            }
        }
    }

    /// The anchor appeared: a baseline never set is absence, so all the anchor holds is new. One
    /// that was set stands: an anchor that returns is measured against what it left.
    pub(super) fn note_appeared(&mut self) {
        if matches!(self, Self::Unset) {
            *self = Self::Absent;
        }
    }

    /// A read is in the view `held` holds: a baseline never set is that view from now on, for what
    /// a watch attached over is never run on. One that was set stands: an anchor that appeared is
    /// measured against its absence, and one that returned against what it left.
    pub(super) fn note_first_view(&mut self, held: &HeldAnchor) {
        if matches!(self, Self::Unset)
            && let Some(view) = held.view()
        {
            *self = Self::Snapshot(view.clone());
        }
    }

    /// How a match enters its dynamic watch's set where this holds nothing of the way to it: with
    /// what the watch attached over, where no read has set it, and as one that appeared otherwise.
    #[must_use]
    pub(super) const fn mint_entry(&self) -> MintEntry {
        match self {
            Self::Unset => MintEntry::Enumerated,
            Self::Absent | Self::Snapshot(_) => MintEntry::Appeared,
        }
    }

    /// A dynamic watch's read is in the view `held` holds: this is that view from now on, but for
    /// `came`, each path the view holds no listing at that appeared since the watch attached
    /// ([`Self::move_to`]). So what this holds denied stood there, unread, and what is read in it
    /// one day stood too; and of a directory that came closed it holds nothing, however long it stays
    /// so. A file that took the anchor's name is such a path, and leaves this as it is.
    pub(super) fn note_view(&mut self, held: &HeldAnchor, came: PathSet, base: &Path) {
        if let Some(view) = held.view() {
            self.move_to(view, &PathScope::Paths(came), base);
        }
    }

    /// Past its fire, move to the view `held` holds, but for what is kept of this one as it moves
    /// ([`burst::PostFireBurst::kept`]), each path read under `base`, the watch's
    /// ([`Self::move_to`]): before it a pin takes the view whole ([`HeldAnchor::pin_burst`]). Asked
    /// where no burst is past its fire, or no view is held, it is its caller's breach, loud in a
    /// debug build, and moves nothing.
    pub(super) fn rebase(&mut self, held: &HeldAnchor, base: &Path) {
        let (Some(view), Some(burst)) = (held.view(), held.post_fire_burst()) else {
            debug_assert!(false, "rebase: no view past a fire to move the baseline to");
            return;
        };
        self.move_to(view, &burst.kept(held.debt()), base);
    }

    /// Become `view`, but for `kept`: each path there keeps the state this baseline holds, and the
    /// whole subtree kept leaves it as it is. A file anchor's leaf is kept or not, whole; a
    /// directory's paths are put back by [`specter_core::keeping`], over this baseline's listing of
    /// it.
    fn move_to(&mut self, view: &TreeSnapshot, kept: &PathScope, base: &Path) {
        let PathScope::Paths(kept) = kept else {
            return;
        };
        if kept.is_empty() {
            *self = Self::Snapshot(view.clone());
            return;
        }
        // A path is kept where an Effect was handed it, or where it appeared closed: neither is
        // before a first view sets one.
        if matches!(self, Self::Unset) {
            debug_assert!(false, "a path kept over a baseline never set: {kept:?}");
            return;
        }
        let rebased = match view {
            TreeSnapshot::File(_) if kept.contains(base) => return,
            TreeSnapshot::File(leaf) => TreeSnapshot::File(leaf.clone()),
            TreeSnapshot::Dir(listing) => {
                let kept = kept.iter().map(AsRef::as_ref);
                match specter_core::keeping(listing, self.dir(), kept, base) {
                    Some(listing) => TreeSnapshot::Dir(listing),
                    None => return,
                }
            }
        };
        *self = Self::Snapshot(rebased);
    }
}

#[cfg(test)]
mod tests {
    //! The fixtures the cells of this module's files share, beside the baseline's own cells.

    use super::{
        Baseline, HeldAnchor, PathScope, PostFirePhase, PreFireBurst, TreeSnapshot, ViewDebt,
        WindowOpening,
    };
    use crate::testkit::SETTLE_SPEC;
    use crate::watch::tests::{path_scope, walk};
    use specter_core::testkit::{dir_snapshot, file_leaf};
    use specter_core::{EntryKind, LossyPath, WindowOrigin, WindowTrigger};
    use std::path::Path;
    use std::sync::Arc;
    use std::time::Instant;

    /// A burst born now over a view none of which is read, timed by [`SETTLE_SPEC`], which nothing
    /// asked for quiet: it rests for its close, due at its birth.
    pub(super) fn batching_burst() -> PreFireBurst {
        PreFireBurst::new(&ViewDebt::new(), None, None, Instant::now(), SETTLE_SPEC)
    }

    /// A window `by` opened at `at`, at no one entry.
    pub(super) const fn opened(at: Instant, by: WindowTrigger) -> WindowOpening {
        WindowOpening { at, origin: WindowOrigin { by, path: None } }
    }

    /// A rebase in flight that no test answers.
    pub(super) fn rebasing() -> PostFirePhase {
        PostFirePhase::Rebasing { walk: walk(Instant::now()), opened: None }
    }

    /// The paths `scope` holds, in its order.
    ///
    /// Panics on the whole subtree, which holds every path and names none.
    pub(super) fn paths(scope: &PathScope) -> Vec<&Path> {
        let PathScope::Paths(paths) = scope else { panic!("the whole subtree, not some paths") };
        paths.iter().map(AsRef::as_ref).collect()
    }

    /// A first view is the baseline where none was ever set, one that shows nothing too, and nothing
    /// asks for quiet over it. Where one was, absence or the tree a lost anchor left, that stands,
    /// under a view of another kind too, and the anchor's appearance asks, by an event at its path.
    #[test]
    fn a_first_view_is_the_baseline_or_is_measured_against_one() {
        let listed = TreeSnapshot::Dir(dir_snapshot(&[("a", EntryKind::File, 1)]));
        let file = TreeSnapshot::File(file_leaf(EntryKind::File, 1));
        let empty = TreeSnapshot::Dir(dir_snapshot(&[]));
        let left =
            Baseline::Snapshot(TreeSnapshot::Dir(dir_snapshot(&[("a", EntryKind::File, 2)])));
        let path: Arc<Path> = Arc::from(Path::new("/w"));
        let appearance =
            WindowOrigin { by: WindowTrigger::Event, path: Some(LossyPath::from(Path::new("/w"))) };
        for view in [listed, file, empty] {
            let mut held = HeldAnchor::new(view.kind());
            held.install_view(view.clone());
            let mut unset = Baseline::Unset;
            assert_eq!(unset.appearance(&path), None);
            unset.note_first_view(&held);
            assert_eq!(unset, Baseline::Snapshot(view.clone()));
            for set in [Baseline::Absent, left.clone()] {
                let mut baseline = set.clone();
                assert_eq!(baseline.appearance(&path), Some(appearance.clone()), "{set:?}");
                baseline.note_first_view(&held);
                assert_eq!(baseline, set, "it stands under {view:?}");
            }
        }
    }

    /// An anchor that appeared is measured against absence: every entry its view holds is created,
    /// a file anchor's own at the path that names the anchor.
    #[test]
    fn an_appearance_is_measured_against_absence() {
        let listing = dir_snapshot(&[("a", EntryKind::File, 1), ("b", EntryKind::File, 2)]);
        let file = file_leaf(EntryKind::File, 1);
        for (view, entries) in
            [(TreeSnapshot::Dir(listing), &["a", "b"][..]), (TreeSnapshot::File(file), &[""])]
        {
            let diff = Baseline::Absent.diff(&view);
            let created: Vec<_> = diff.created.iter().map(|e| e.relative.as_str()).collect();
            assert_eq!(created, entries);
        }
    }

    /// A rebase moves the baseline to the view, but for what is kept: a file at the state the
    /// baseline holds there, or out of one that is absence; and the whole of it, where the whole
    /// subtree is kept, or the anchor itself over absence or a file's leaf.
    #[test]
    fn a_rebase_keeps_the_state_of_each_path_kept() {
        let dir = |files: &[(&str, u64)]| {
            let files: Vec<_> =
                files.iter().map(|&(name, inode)| (name, EntryKind::File, inode)).collect();
            Baseline::Snapshot(TreeSnapshot::Dir(dir_snapshot(&files)))
        };
        let leaf =
            |inode| Baseline::Snapshot(TreeSnapshot::File(file_leaf(EntryKind::File, inode)));
        // `prior` moved to the tree of `view`, but for `kept`.
        let rebased = |prior: &Baseline, view: &Baseline, kept: &PathScope| {
            let Baseline::Snapshot(view) = view else { panic!("a view is a tree") };
            let mut baseline = prior.clone();
            baseline.move_to(view, kept, Path::new("/w"));
            baseline
        };
        let (prior, view) = (dir(&[("f", 1), ("g", 1)]), dir(&[("f", 2), ("g", 2)]));
        let (file, anchor) = (path_scope(&["/w/f"]), path_scope(&["/w"]));

        assert_eq!(rebased(&prior, &view, &PathScope::Whole), prior, "the whole subtree is kept");
        let moved = dir(&[("f", 1), ("g", 2)]);
        assert_eq!(rebased(&prior, &view, &file), moved, "`f` keeps its state, `g` moves");
        let moved = dir(&[("g", 2)]);
        assert_eq!(rebased(&Baseline::Absent, &view, &file), moved, "`f` alone stays out");
        let absent = rebased(&Baseline::Absent, &view, &anchor);
        assert_eq!(absent, Baseline::Absent, "the anchor is kept over absence");

        assert_eq!(rebased(&leaf(1), &leaf(2), &anchor), leaf(1), "a file anchor's own path");
        let elsewhere = path_scope(&["/elsewhere"]);
        assert_eq!(rebased(&leaf(1), &leaf(2), &elsewhere), leaf(2), "it keys nothing here");
    }
}
