//! Discovery — the matches a dynamic watch's view lists, and the watches it holds them by.
//!
//! A dynamic watch walks its pattern's chain and runs nothing: it holds a watch a match, minted and
//! reaped here, which runs for itself. What its view lists is read whole into a [`MatchSet`], beside
//! the baseline, in the turn that takes an answer in, which says what that owes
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
use smallvec::SmallVec;
use specter_core::{
    ChildEntry, DetachReason, DirChild, DirSnapshot, EntryPath, MintEntry, PriorDir, ResourceId,
    ResourceKind, UnwatchableKind, WatchId,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

/// A match a watch can anchor: its path under the dynamic watch's anchor, and the kind it is listed
/// as. Its slot is made as it is minted, for its watch to hold: until then nothing would hold it.
#[derive(Debug, Eq, PartialEq)]
struct Match {
    relative: EntryPath,
    kind: ResourceKind,
    /// How it enters where its dynamic watch holds none there: as its directory does
    /// ([`MatchSet::resolve_level`]).
    entry: MintEntry,
}

/// A match no watch can anchor ([`specter_core::Diagnostic::DiscoveryUnsupportedAnchorKind`]), by
/// its path under the dynamic watch's anchor.
#[derive(Debug)]
pub(crate) struct UnsupportedMatch {
    pub(crate) relative: EntryPath,
    pub(crate) kind: UnwatchableKind,
}

/// What a dynamic watch's view says of its pattern.
#[derive(Debug)]
pub(crate) struct MatchSet {
    /// The slot of the anchor the matches' paths are under.
    anchor: ResourceId,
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
    /// What a view that is a file, that of `anchor` at `path`, says of the pattern: nothing of any
    /// match, there or gone. `entry` is how one would enter ([`Self::resolve`]).
    pub(crate) fn from_file(anchor: ResourceId, path: Arc<Path>, entry: MintEntry) -> Self {
        let unlisted = BTreeMap::from([(path, entry)]);
        Self { anchor, matched: Vec::new(), unsupported: None, unlisted }
    }

    /// Walk `listing`, that of `anchor` at `base`, beside `prior`, what the baseline holds for its
    /// root, down to the terminus `terminus_depth` levels below (at least one, by the pattern's
    /// parser). `entry` is how a match enters where the baseline holds nothing of the way to it.
    pub(crate) fn resolve(
        anchor: ResourceId, base: &Path, listing: &DirSnapshot, prior: PriorDir<'_>,
        entry: MintEntry, terminus_depth: u32,
    ) -> Self {
        let mut set =
            Self { anchor, matched: Vec::new(), unsupported: None, unlisted: BTreeMap::new() };
        set.resolve_level(base, &EntryPath::BASE, listing, prior, entry, terminus_depth);
        set
    }

    /// One level of [`Self::resolve`]: `listing` is listed at `dir`, a path under `base`, the
    /// baseline holds `prior` for it, what it lists enters as `entry`, and its entries are matches
    /// at `depth` one.
    fn resolve_level(
        &mut self, base: &Path, dir: &EntryPath, listing: &DirSnapshot, prior: PriorDir<'_>,
        entry: MintEntry, depth: u32,
    ) {
        if depth == 1 {
            for (name, child) in listing.entries() {
                match ResourceKind::try_from(child.kind()) {
                    Ok(kind) => self.matched.push(Match { relative: dir.child(name), kind, entry }),
                    Err(kind) => {
                        self.unsupported.get_or_insert_with(|| UnsupportedMatch {
                            relative: dir.child(name),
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
                    self.resolve_level(base, &dir.child(name), below, prior, entry, depth - 1);
                }
                DirChild::Denied(_) => {
                    self.unlisted.insert(Arc::from(dir.child(name).under(base)), entry);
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
        for &Match { ref relative, kind, entry } in &matches.matched {
            let terminus = self.tree.ensure_descendant(matches.anchor, relative.segments());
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
    use specter_core::testkit::{
        covered, covered_at, denied, dir_snapshot, dir_snapshot_nested, entry_path, leaf, uncovered,
    };
    use specter_core::{
        DirSnapshot, EntryKind, MintEntry, PriorDir, ResourceId, ResourceKind, UnwatchableKind,
    };
    use std::path::Path;

    /// What `listing`, the anchor's at `/srv`, says beside `prior` of a pattern whose terminus lies
    /// `depth` levels below, each match it lists entering as one that appeared where `prior` holds
    /// nothing of the way.
    fn resolve(listing: &DirSnapshot, prior: PriorDir<'_>, depth: u32) -> MatchSet {
        let (anchor, base) = (ResourceId::default(), Path::new("/srv"));
        MatchSet::resolve(anchor, base, listing, prior, MintEntry::Appeared, depth)
    }

    /// The match at `relative`, listed as `kind`, which enters as `entry`.
    fn matched(relative: &str, kind: ResourceKind, entry: MintEntry) -> Match {
        Match { relative: entry_path(relative), kind, entry }
    }

    /// At depth one every entry of the anchor is a match. Those a watch can anchor come in path
    /// order, kinded as listed; of the others the walk keeps the first by path, and goes on past
    /// each.
    #[test]
    fn depth_one_resolves_matches_in_path_order_and_keeps_the_first_unsupported() {
        let listing = dir_snapshot(&[
            ("c", EntryKind::Special, 3),
            ("a", EntryKind::Dir, 1),
            ("d", EntryKind::Symlink, 4),
            ("b.log", EntryKind::File, 2),
            ("e", EntryKind::Dir, 5),
        ]);

        let set = resolve(&listing, PriorDir::Unseen, 1);

        assert_eq!(
            set.matched,
            [
                matched("a", ResourceKind::Dir, MintEntry::Appeared),
                matched("b.log", ResourceKind::File, MintEntry::Appeared),
                matched("e", ResourceKind::Dir, MintEntry::Appeared),
            ],
        );
        let skipped = set.unsupported.expect("a fifo and a symlink match");
        assert_eq!((skipped.relative.as_str(), skipped.kind), ("c", UnwatchableKind::Special));
    }

    /// At depth three the walk descends the directories the view lists, and passes by what the walker
    /// never lists above a terminus; one listed at the terminus is a match, not a level. What a
    /// directory lists enters as it does: with what stood where the baseline holds that very
    /// directory denied, however many levels beneath, and otherwise as the directory above. One the
    /// view holds denied is told how it enters the same way.
    #[test]
    fn depth_three_walks_the_chain_beside_the_baseline() {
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
        let prior = PriorDir::root(Some(&baseline), view.root_metadata().fs_id());

        let set = resolve(&view, prior, 3);

        let stood = [
            matched("outer/d/m", ResourceKind::Dir, MintEntry::Enumerated),
            matched("read/inner/m", ResourceKind::Dir, MintEntry::Enumerated),
        ];
        assert_eq!(
            set.matched,
            [
                matched("outer/d/m", ResourceKind::Dir, MintEntry::Enumerated),
                matched("read/d/l.txt", ResourceKind::File, MintEntry::Appeared),
                matched("read/d/w", ResourceKind::Dir, MintEntry::Appeared),
                matched("read/inner/m", ResourceKind::Dir, MintEntry::Enumerated),
                matched("swapped/d/m", ResourceKind::Dir, MintEntry::Appeared),
            ],
        );
        let unlisted = |entry| set.unlisted(entry).map(AsRef::as_ref).collect::<Vec<_>>();
        let shut = ["/srv/outer/shut", "/srv/shut"].map(Path::new);
        assert_eq!(unlisted(MintEntry::Enumerated), shut);
        assert_eq!(
            unlisted(MintEntry::Appeared),
            ["/srv/came", "/srv/swapped/shut"].map(Path::new)
        );
        assert_eq!(set.enumerated().matched, stood);
    }
}
