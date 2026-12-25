//! Discovery — the matches a dynamic watch's view lists, and the watches it holds them by.
//!
//! A dynamic watch walks its pattern's chain and runs nothing: it holds a watch a match, minted and
//! reaped here, which runs for itself. What its view lists is read whole into a [`MatchSet`], beside
//! the Tree and the baseline, in the turn that takes an answer in, which says what that owes
//! ([`crate::watch::HeldAnchor::match_view`]): while the tree moves, a watch on each match that stood
//! there as the dynamic watch attached ([`Engine::mint_matches`]); once nothing moves, a pass
//! ([`Engine::reconcile_matches`]). The pass holds `T`, the matches the view lists, against `M`,
//! those the dynamic watch holds ([`crate::watch::Watches::minted`]). It mints `T ∖ M`, and where a
//! listing answers for it reaps `M ∖ T`. The set is whole, not a commit's diff, which names only
//! what the tree did, so a first read, an event's burst, an anchor's return and a forced ceiling
//! are one idempotent reconciliation.
//!
//! `M` alone says what was minted, and outlives an anchor's loss, an overflow and an edit. How a
//! match enters is told by the baseline, which follows each read
//! ([`crate::watch::Baseline::note_view`]), and never by how the burst was born: one made while a
//! read is out, or in an overflow's blind window, appeared.
//!
//! Membership is slot identity: `(parent, segment)` survives delete-and-recreate, so a match replaced
//! in place stays in `M ∩ T` and keeps its watch — number, fire history, dedup identity — which holds
//! what took its name, and runs on it. A dynamic watch's matches leave before it does
//! ([`Engine::detach`]).

use crate::Engine;
use crate::step::Step;
use crate::tree::Tree;
use compact_str::CompactString;
use smallvec::SmallVec;
use specter_core::{
    ChildEntry, DetachReason, DirChild, DirSnapshot, MintEntry, PriorDir, ResourceId, ResourceKind,
    UnwatchableKind, WatchId,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

/// A match a watch can anchor: its name in the directory at the slot `dir`, and the kind that lists
/// it as. Its own slot is made as it is minted, for its watch to hold: until then nothing would hold
/// it.
#[derive(Debug, Eq, PartialEq)]
struct Match {
    dir: ResourceId,
    name: CompactString,
    kind: ResourceKind,
    /// How it enters where its dynamic watch holds none there: as its directory does
    /// ([`MatchSet::resolve_level`]).
    entry: MintEntry,
}

/// A match no watch can anchor ([`specter_core::Diagnostic::DiscoveryUnsupportedAnchorKind`]), by
/// its directory's slot and its name: it takes no slot, and its path is spelled only for the line a
/// dynamic watch makes once.
#[derive(Debug)]
pub(crate) struct UnsupportedMatch {
    pub(crate) dir: ResourceId,
    pub(crate) name: CompactString,
    pub(crate) kind: UnwatchableKind,
}

/// What a dynamic watch's view says of its pattern.
#[derive(Debug)]
pub(crate) struct MatchSet {
    /// The matches a watch can anchor, in path order: the order they are minted in.
    matched: Vec<Match>,
    /// The first match no watch can anchor, in path order.
    unsupported: Option<UnsupportedMatch>,
    /// Where on the chain the view holds no listing, by path: each directory it holds denied, and
    /// the anchor itself where that is a file. Nothing beneath one is known, there or gone; and each
    /// stands beside how what it lists is to enter, once it is listed.
    unlisted: BTreeMap<Arc<Path>, MintEntry>,
}

impl MatchSet {
    /// What a view that is a file, the anchor's at `path`, says of the pattern: nothing of any match,
    /// there or gone. `entry` is how one would enter ([`Self::resolve`]).
    pub(crate) fn from_file(path: Arc<Path>, entry: MintEntry) -> Self {
        let unlisted = BTreeMap::from([(path, entry)]);
        Self { matched: Vec::new(), unsupported: None, unlisted }
    }

    /// Walk `listing`, the Tree under its slot `anchor` and `prior` — what the baseline holds for
    /// `listing`'s root — in lockstep, down to the terminus `terminus_depth` levels below the anchor
    /// (at least one, by the pattern's parser). `entry` is how a match enters where the baseline
    /// holds nothing of the way to it.
    pub(crate) fn resolve(
        tree: &Tree, anchor: ResourceId, listing: &DirSnapshot, prior: PriorDir<'_>,
        entry: MintEntry, terminus_depth: u32,
    ) -> Self {
        let mut set = Self { matched: Vec::new(), unsupported: None, unlisted: BTreeMap::new() };
        set.resolve_level(tree, anchor, listing, prior, entry, terminus_depth);
        set
    }

    /// One level of [`Self::resolve`]: `listing` is listed at `dir`, the baseline holds `prior` for
    /// it, what it lists enters as `entry`, and its entries are matches at `depth` one.
    ///
    /// Panics where the Tree holds no slot for a directory the view lists, which its watch's claim
    /// there holds.
    fn resolve_level(
        &mut self, tree: &Tree, dir: ResourceId, listing: &DirSnapshot, prior: PriorDir<'_>,
        entry: MintEntry, depth: u32,
    ) {
        if depth == 1 {
            for (name, child) in listing.entries() {
                match ResourceKind::try_from(child.kind()) {
                    Ok(kind) => self.matched.push(Match { dir, name: name.clone(), kind, entry }),
                    Err(kind) => {
                        self.unsupported.get_or_insert_with(|| UnsupportedMatch {
                            dir,
                            name: name.clone(),
                            kind,
                        });
                    }
                }
            }
            return;
        }
        for (name, child) in listing.entries() {
            // The walker lists neither a leaf nor a boundary above a terminus.
            let ChildEntry::Dir(child) = child else { continue };
            let prior = prior.child(name, child.fs_id());
            // One the baseline holds denied stood there unread, and so did all that lies in it, a
            // directory closed in its turn too. Any other enters as the directory above it does.
            let entry = match prior {
                PriorDir::Denied => MintEntry::Enumerated,
                PriorDir::Listed(_) | PriorDir::Unseen => entry,
            };
            match child {
                DirChild::Covered(below) => {
                    let dir = tree.find(dir, name).expect("a directory the view lists is claimed");
                    self.resolve_level(tree, dir, below, prior, entry, depth - 1);
                }
                DirChild::Denied(_) => {
                    let above = tree.path_of(dir).expect("a directory the view lists is claimed");
                    self.unlisted.insert(Arc::from(above.join(name.as_str())), entry);
                }
                DirChild::Uncovered(_) => {}
            }
        }
    }

    /// Of its matches, those alone that stood there as the watch attached.
    #[must_use]
    pub(crate) fn enumerated(mut self) -> Self {
        self.matched.retain(|found| found.entry == MintEntry::Enumerated);
        self
    }

    /// The paths the view holds no listing at whose matches are to enter as `entry`, in path order.
    pub(crate) fn unlisted(&self, entry: MintEntry) -> impl Iterator<Item = &Arc<Path>> + '_ {
        self.unlisted.iter().filter(move |&(_, &found)| found == entry).map(|(path, _)| path)
    }

    /// Whether the view holds no listing at `path`, a directory of the chain.
    #[must_use]
    pub(crate) fn is_unlisted(&self, path: &Path) -> bool {
        self.unlisted.contains_key(path)
    }
}

impl Engine {
    /// Each match of `matches` the dynamic watch `template` lacks is minted ([`Self::mint`]), in
    /// path order: the order the step says their lines in, and in which identically driven engines
    /// mint identical numbers. Hands back the slot of each, minted now or before.
    pub(crate) fn mint_matches(
        &mut self, template: WatchId, matches: &MatchSet, step: &mut Step,
    ) -> BTreeSet<ResourceId> {
        let mut listed = BTreeSet::new();
        for &Match { dir, ref name, kind, entry } in &matches.matched {
            let terminus =
                self.tree.ensure_child(dir, name).expect("a directory the view lists is claimed");
            // What it minted here is held at this slot, whatever its watch holds of it: a match that
            // waits for its anchor, or rests on a refusal, is held there still.
            if self.watches.minted_at(template, terminus).is_none() {
                self.mint(template, terminus, kind, entry, step);
            }
            listed.insert(terminus);
        }
        listed
    }

    /// The pass the dynamic watch `template` owes where nothing moves: the matches it holds are
    /// brought to `matches`, those its view lists. Each it lacks is minted ([`Self::mint_matches`]).
    /// Each a listing answers for and does not hold — its directory lists no such name, or one no
    /// watch can anchor, or a directory above it is itself gone — is detached under
    /// [`DetachReason::MatchVanished`], which its detach says. And the dynamic watch is told what
    /// they leave it ([`crate::watch::WatchState::close_pass`]).
    ///
    /// Every mint precedes every reap, so no number a reap frees is reused by a mint of the same
    /// pass.
    ///
    /// No unchanged hash skips a pass: a view its baseline holds may list what waited for quiet,
    /// and a matched file's size and mtime move the hash where a pass reads names and kinds alone.
    pub(crate) fn reconcile_matches(
        &mut self, template: WatchId, matches: MatchSet, step: &mut Step,
    ) {
        let listed = self.mint_matches(template, &matches, step);
        // Where the view holds no listing nothing is certified, there or gone.
        let is_known = |terminus| {
            self.tree
                .path_of(terminus)
                .is_some_and(|path| !path.ancestors().any(|dir| matches.is_unlisted(dir)))
        };
        // Collected before the first detach, which writes the set it is read from.
        let vanished: SmallVec<[WatchId; 4]> = self
            .watches
            .minted(template)
            .filter(|&(terminus, _)| !listed.contains(&terminus) && is_known(terminus))
            .map(|(_, watch)| watch)
            .collect();
        for watch in vanished {
            self.detach(watch, DetachReason::MatchVanished, step);
        }
        // Counted once the pass has reaped, or what vanished would count toward the fan-out.
        let minted_count = self.watches.minted(template).len();
        self.lend(template, step, |state, turn| {
            state.close_pass(minted_count, matches.unsupported, turn);
        });
    }
}

#[cfg(test)]
mod tests {
    //! Unit pins for the lockstep a view is read by ([`MatchSet::resolve`]). The end-to-end lifecycle
    //! lives in `tests/engine/discovery.rs`.

    use super::{Match, MatchSet};
    use crate::tree::Tree;
    use specter_core::testkit::{
        covered, covered_at, denied, dir_snapshot, dir_snapshot_nested, leaf, uncovered,
    };
    use specter_core::{
        DirSnapshot, EntryKind, MintEntry, PriorDir, ResourceId, ResourceKind, UnwatchableKind,
    };
    use std::path::Path;
    use std::sync::Arc;

    /// A Tree holding the FS root and the anchor `/srv` beneath it.
    fn anchored() -> (Tree, ResourceId) {
        let mut tree = Tree::default();
        let root = tree.ensure_root();
        let srv = tree.ensure_child(root, "srv").expect("live root");
        (tree, srv)
    }

    /// At depth one every entry of the anchor is a match. Those a watch can anchor come in path
    /// order, kinded as listed; of the others the walk keeps the first by path, and goes on past
    /// each. It makes a slot for none.
    #[test]
    fn depth_one_resolves_matches_in_path_order_and_keeps_the_first_unsupported() {
        let (tree, srv) = anchored();
        let listing = dir_snapshot(&[
            ("c", EntryKind::Special, 3),
            ("a", EntryKind::Dir, 1),
            ("d", EntryKind::Symlink, 4),
            ("b.log", EntryKind::File, 2),
            ("e", EntryKind::Dir, 5),
        ]);

        let set = MatchSet::resolve(&tree, srv, &listing, PriorDir::Unseen, MintEntry::Appeared, 1);

        let matched = |name: &str, kind| Match {
            dir: srv,
            name: name.into(),
            kind,
            entry: MintEntry::Appeared,
        };
        assert_eq!(
            set.matched,
            [
                matched("a", ResourceKind::Dir),
                matched("b.log", ResourceKind::File),
                matched("e", ResourceKind::Dir),
            ],
        );
        let skipped = set.unsupported.expect("a fifo and a symlink match");
        assert_eq!(
            (skipped.dir, skipped.name.as_str(), skipped.kind),
            (srv, "c", UnwatchableKind::Special),
        );
        assert_eq!(tree.len(), 2, "`/` and `/srv` alone");
    }

    /// At depth three the walk descends the directories the view lists, each at the slot its claim
    /// holds, and passes by what the walker never lists above a terminus; one listed at the terminus
    /// is a match, not a level. What a directory lists enters as it does: with what stood where the
    /// baseline holds that very directory denied, however many levels beneath, and otherwise as the
    /// directory above. One the view holds denied is told how it enters the same way.
    #[test]
    fn depth_three_walks_the_chain_beside_the_tree_and_the_baseline() {
        let (mut tree, srv) = anchored();
        let mut slot = |path: [&str; 2]| {
            path.iter().fold(srv, |dir, name| tree.ensure_child(dir, name).expect("live parent"))
        };
        let [read, inner, outer, swapped] =
            [["read", "d"], ["read", "inner"], ["outer", "d"], ["swapped", "d"]].map(&mut slot);
        let m = |inode| [("m", uncovered(inode))];
        // Closed as the dynamic watch attached: `outer`, `shut`, `swapped` and `read/inner`.
        let baseline = dir_snapshot_nested(&[
            ("outer", denied(10)),
            ("read", covered_at(20, &[("d", covered_at(21, &[])), ("inner", denied(22))])),
            ("shut", denied(30)),
            ("swapped", denied(40)),
        ]);
        let deep = [("deep", EntryKind::File, 99)];
        let d = [("l.txt", leaf(EntryKind::File, 13)), ("w", covered(dir_snapshot(&deep)))];
        let view = dir_snapshot_nested(&[
            ("came", denied(50)),
            ("early.txt", leaf(EntryKind::File, 1)),
            ("outer", covered_at(10, &[("d", covered_at(11, &m(12))), ("shut", denied(14))])),
            (
                "read",
                covered_at(20, &[("d", covered_at(21, &d)), ("inner", covered_at(22, &m(23)))]),
            ),
            ("sealed", uncovered(2)),
            ("shut", denied(30)),
            // Another directory under the name of one that stood closed.
            ("swapped", covered_at(41, &[("d", covered_at(42, &m(43))), ("shut", denied(44))])),
        ]);
        let resolve = |view: &Arc<DirSnapshot>| {
            let prior = PriorDir::root(Some(&baseline), view.root_metadata().fs_id());
            MatchSet::resolve(&tree, srv, view, prior, MintEntry::Appeared, 3)
        };

        let set = resolve(&view);

        let matched = |dir, name: &str, kind, entry| Match { dir, name: name.into(), kind, entry };
        assert_eq!(
            set.matched,
            [
                matched(outer, "m", ResourceKind::Dir, MintEntry::Enumerated),
                matched(read, "l.txt", ResourceKind::File, MintEntry::Appeared),
                matched(read, "w", ResourceKind::Dir, MintEntry::Appeared),
                matched(inner, "m", ResourceKind::Dir, MintEntry::Enumerated),
                matched(swapped, "m", ResourceKind::Dir, MintEntry::Appeared),
            ],
        );
        let unlisted = |entry| set.unlisted(entry).map(AsRef::as_ref).collect::<Vec<_>>();
        let stood = ["/srv/outer/shut", "/srv/shut"].map(Path::new);
        assert_eq!(unlisted(MintEntry::Enumerated), stood);
        assert_eq!(
            unlisted(MintEntry::Appeared),
            ["/srv/came", "/srv/swapped/shut"].map(Path::new)
        );
        let stood: Vec<_> = resolve(&view).enumerated().matched.iter().map(|m| m.dir).collect();
        assert_eq!(stood, [outer, inner]);
    }
}
