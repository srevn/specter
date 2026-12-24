//! Discovery — what a stable verdict on a dynamic watch does: the matches it holds are made to match
//! what the certified snapshot lists.
//!
//! A dynamic watch walks its chain and stamps a watch on each match. It fires attachments and
//! detachments, never Effects, so its burst pins, as any that starts no run, and what it owes is a
//! pass ([`crate::watch::AnswerVerdict::OwesPass`]). What it mints comes and goes through
//! [`Engine::reconcile_matches`] as the tree moves, and its enumeration is closed where its anchor
//! appeared ([`crate::watch::WatchState::hold_anchor`]); its matches leave before it does
//! ([`Engine::detach`]).
//!
//! The view is read once, beside the Tree and the baseline, into a [`MatchSet`] — the matches `T`,
//! each at its slot — in the turn that concluded, before its pin moves that baseline
//! ([`crate::watch::HeldAnchor::conclude`]). The pass holds it against the matches the dynamic watch
//! holds, `M` ([`crate::watch::Watches::minted`]): it mints `T ∖ M`, reaps `M ∖ T` where a listing
//! answers for it, and closes. The set is whole, not a commit's diff, which names only what the tree
//! did, so a cold Seed's first enumeration, an event's burst, an anchor's return and a forced ceiling
//! are one idempotent reconciliation.
//!
//! A miss enters as its dynamic watch's miss (`MintState::miss`) in a branch that stood, and as an
//! enumeration in one that opened ([`Match::entry`]). The rule reads the dynamic watch and the
//! baseline, never how the burst was born, so a reseed after an overflow or a recovery still fires
//! for a match that appeared in the blind window: `M` outlives anchor loss, overflow and baseline
//! clears. The baseline outlives an anchor loss, and is the set's prior where the anchor returns as
//! the same directory: a branch that opened across a loss enters by the dynamic watch's miss where
//! the anchor was made again.
//!
//! Membership is slot identity: `(parent, segment)` survives delete-and-recreate, so a match replaced
//! in place stays in `M ∩ T` and keeps its watch — number, fire history, dedup identity — which holds
//! what took its name, and runs on it.

use crate::Engine;
use crate::step::Step;
use crate::tree::Tree;
use compact_str::CompactString;
use smallvec::SmallVec;
use specter_core::{
    ChildEntry, DetachReason, DirChild, DirSnapshot, MintEntry, PriorDir, ResourceId, ResourceKind,
    UnwatchableKind, WatchId,
};
use std::collections::BTreeSet;

/// A match a watch can anchor: its slot, and the kind its listing gives.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Match {
    resource: ResourceId,
    kind: ResourceKind,
    /// How it enters where its dynamic watch holds none there: as that watch's miss does, where the
    /// baseline read its branch, or held nothing of it. Where a chain directory above it is this
    /// same directory, recorded denied in the baseline, it is an enumeration, whatever the miss: it
    /// is first seen now that its branch opened, and may predate the watch.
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

/// What a certified snapshot says of a pattern, read beside the Tree and the baseline.
///
/// [`Self::resolve`] alone makes one, of a listing: a pass over a set that none answered for would
/// remove every match its dynamic watch holds.
#[derive(Debug)]
pub(crate) struct MatchSet {
    /// The matches a watch can anchor, in path order: the order a pass mints in.
    matched: Vec<Match>,
    /// Their slots: the set a match is held against.
    resources: BTreeSet<ResourceId>,
    /// The slots of the chain directories the snapshot holds denied, where the Tree holds one.
    denied: SmallVec<[ResourceId; 2]>,
    /// The first match no watch can anchor, in path order.
    unsupported: Option<UnsupportedMatch>,
}

impl MatchSet {
    /// Walk `listing`, the Tree under its slot `anchor` and `prior` — what the baseline holds for
    /// `listing`'s root — in lockstep, down to the terminus `terminus_depth` levels below the anchor
    /// (at least one, by the pattern's parser). Each chain directory resolves to its slot once, the
    /// one its view's claim holds; a match's slot is made where the Tree holds none, for the match
    /// the pass mints there. `miss` is how one enters in a branch that stood ([`Match::entry`]).
    pub(crate) fn resolve(
        tree: &mut Tree, anchor: ResourceId, listing: &DirSnapshot, prior: PriorDir<'_>,
        miss: MintEntry, terminus_depth: u32,
    ) -> Self {
        let mut set = Self {
            matched: Vec::new(),
            resources: BTreeSet::new(),
            denied: SmallVec::new(),
            unsupported: None,
        };
        set.resolve_level(tree, anchor, listing, prior, miss, terminus_depth);
        set
    }

    /// One level of [`Self::resolve`]: `listing` is listed at `resource`, the baseline holds `prior`
    /// for it, a match of its branch enters as `entry`, and its entries are matches at `depth` one.
    fn resolve_level(
        &mut self, tree: &mut Tree, resource: ResourceId, listing: &DirSnapshot,
        prior: PriorDir<'_>, entry: MintEntry, depth: u32,
    ) {
        if depth == 1 {
            for (name, child) in listing.entries() {
                match ResourceKind::try_from(child.kind()) {
                    Ok(kind) => {
                        let resource = listed_slot(tree, resource, name);
                        self.resources.insert(resource);
                        self.matched.push(Match { resource, kind, entry });
                    }
                    Err(kind) => {
                        self.unsupported.get_or_insert_with(|| UnsupportedMatch {
                            dir: resource,
                            name: name.clone(),
                            kind,
                        });
                    }
                }
            }
            return;
        }
        for (name, child) in listing.entries() {
            match child {
                ChildEntry::Dir(DirChild::Covered(below)) => {
                    // An opened branch is one all the way down: below a directory the baseline could
                    // not read it saw nothing, so `prior` turns `Unseen` there.
                    let prior = prior.child(name, below.root_metadata().fs_id());
                    let entry = match prior {
                        PriorDir::Denied => MintEntry::Enumerated,
                        PriorDir::Listed(_) | PriorDir::Unseen => entry,
                    };
                    let resource = listed_slot(tree, resource, name);
                    self.resolve_level(tree, resource, below, prior, entry, depth - 1);
                }
                ChildEntry::Dir(DirChild::Denied(_)) => {
                    self.denied.extend(tree.find(resource, name));
                }
                // The walker lists neither above a terminus.
                ChildEntry::Dir(DirChild::Uncovered(_)) | ChildEntry::Leaf(_) => {}
            }
        }
    }

    /// True iff a listing answers for `resource` and does not hold it: its directory lists no such
    /// name, or one no watch can anchor, or a directory above it is itself absent. Beneath a
    /// directory the snapshot holds denied nothing is certified, present or absent; a slot there
    /// has that directory's slot for an ancestor, since identity is `(parent, segment)`, and where
    /// the Tree holds none for it, no match lies beneath it.
    fn certifies_absent(&self, tree: &Tree, resource: ResourceId) -> bool {
        !self.resources.contains(&resource)
            && !tree.ancestors(resource).any(|above| self.denied.contains(&above))
    }
}

/// The slot of the listed entry `name` in the directory at `dir`.
fn listed_slot(tree: &mut Tree, dir: ResourceId, name: &str) -> ResourceId {
    tree.ensure_child(dir, name)
        .expect("the walk descends from a live watch's anchor, through slots it resolved")
}

impl Engine {
    /// The pass the dynamic watch `template` owes as it concludes: the matches it holds are brought
    /// to `matches`, those its view lists. Each it lacks is minted ([`Self::mint`]); each a listing
    /// certifies absent ([`MatchSet::certifies_absent`]) is detached under
    /// [`DetachReason::MatchVanished`], which its detach says; and the dynamic watch is told what
    /// they leave it ([`crate::watch::WatchState::close_pass`]).
    ///
    /// Matches are minted in path order, which is the order the step says their lines in, and
    /// identically driven engines mint identical numbers. Every mint precedes every reap, so no
    /// number a reap frees is reused by a mint of the same pass.
    ///
    /// No unchanged hash skips a pass: a first walk's view is its baseline, and owes every mint;
    /// and a matched file's size and mtime move the hash where a pass reads names and kinds alone.
    pub(crate) fn reconcile_matches(
        &mut self, template: WatchId, matches: MatchSet, step: &mut Step,
    ) {
        for &Match { resource, kind, entry } in &matches.matched {
            // What it minted here is held at this slot, whatever its watch holds of it: a match that
            // waits for its anchor, or rests on a refusal, is held there still.
            if self.watches.minted_at(template, resource).is_none() {
                self.mint(template, resource, kind, entry, step);
            }
        }
        // Collected before the first detach, which writes the set it is read from.
        let vanished: SmallVec<[WatchId; 4]> = self
            .watches
            .minted(template)
            .filter(|&(anchor, _)| matches.certifies_absent(&self.tree, anchor))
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
    //! Unit pins for the pass's walk ([`MatchSet::resolve`]). The end-to-end lifecycle lives in
    //! `tests/engine/discovery.rs`.

    use super::{Match, MatchSet};
    use crate::tree::Tree;
    use specter_core::testkit::{
        covered, covered_at, denied, dir_snapshot, dir_snapshot_nested, leaf, uncovered,
    };
    use specter_core::{EntryKind, MintEntry, PriorDir, ResourceId, ResourceKind, UnwatchableKind};

    /// A Tree holding the FS root and the anchor `/srv` beneath it.
    fn anchored() -> (Tree, ResourceId) {
        let mut tree = Tree::default();
        let root = tree.ensure_root();
        let srv = tree.ensure_child(root, "srv").expect("live root");
        (tree, srv)
    }

    /// At depth one every entry of the anchor is a match. Those a watch can anchor resolve at their
    /// slots, kinded as listed, in path order; of the others the walk keeps the first by path, makes
    /// a slot for none, and goes on past each.
    #[test]
    fn depth_one_resolves_matches_in_path_order_and_keeps_the_first_unsupported() {
        let (mut tree, srv) = anchored();
        let snapshot = dir_snapshot(&[
            ("c", EntryKind::Special, 3),
            ("a", EntryKind::Dir, 1),
            ("d", EntryKind::Symlink, 4),
            ("b.log", EntryKind::File, 2),
            ("e", EntryKind::Dir, 5),
        ]);

        let set =
            MatchSet::resolve(&mut tree, srv, &snapshot, PriorDir::Unseen, MintEntry::Appeared, 1);

        let at = |name| tree.find(srv, name).expect("resolved");
        assert_eq!(
            set.matched,
            [
                Match { resource: at("a"), kind: ResourceKind::Dir, entry: MintEntry::Appeared },
                Match {
                    resource: at("b.log"),
                    kind: ResourceKind::File,
                    entry: MintEntry::Appeared
                },
                Match { resource: at("e"), kind: ResourceKind::Dir, entry: MintEntry::Appeared },
            ],
        );
        let skipped = set.unsupported.expect("a fifo and a symlink match");
        assert_eq!(
            (skipped.dir, skipped.name.as_str(), skipped.kind),
            (srv, "c", UnwatchableKind::Special),
        );
        assert_eq!(
            (tree.find(srv, "c"), tree.find(srv, "d")),
            (None, None),
            "no slot is made for a match no watch can anchor",
        );
    }

    /// At depth three the walk descends the `Covered` chain directories, making each slot the Tree
    /// lacks, and passes by what the walker never lists above a terminus; a `Covered` directory at
    /// the terminus is a match, not a level. A denied chain directory is recorded by its slot, so
    /// nothing beneath it is certified absent, and a match beneath a directory the baseline held
    /// denied is in a branch that opened, however many levels beneath.
    #[test]
    fn depth_three_walks_the_chain_beside_the_tree_and_the_baseline() {
        let (mut tree, srv) = anchored();
        // A match minted beneath `locked` before it was denied holds that slot chain.
        let kept = ["locked", "q", "m"]
            .iter()
            .fold(srv, |dir, name| tree.ensure_child(dir, name).expect("live parent"));
        let prior =
            dir_snapshot_nested(&[("o", covered_at(40, &[("p", denied(41))])), ("r", denied(50))]);
        let snapshot = dir_snapshot_nested(&[
            ("early.txt", leaf(EntryKind::File, 1)),
            ("sealed", uncovered(2)),
            ("locked", denied(3)),
            ("o", covered_at(40, &[("p", covered_at(41, &[("m", uncovered(42))]))])),
            ("r", covered_at(50, &[("s", covered_at(51, &[("m", uncovered(52))]))])),
            (
                "x",
                covered_at(
                    10,
                    &[(
                        "y",
                        covered_at(
                            11,
                            &[
                                ("log", uncovered(12)),
                                ("w", covered(dir_snapshot(&[("deep", EntryKind::File, 99)]))),
                                ("z.txt", leaf(EntryKind::File, 13)),
                            ],
                        ),
                    )],
                ),
            ),
        ]);
        assert_eq!(tree.find(srv, "x"), None, "premise: no slot for x");

        let set = MatchSet::resolve(
            &mut tree,
            srv,
            &snapshot,
            PriorDir::root(Some(&prior), snapshot.root_metadata().fs_id()),
            MintEntry::Appeared,
            3,
        );

        let at = |path: &[&str]| path.iter().try_fold(srv, |dir, name| tree.find(dir, name));
        let slot = |path: &[&str]| at(path).expect("resolved");
        let matched = |path: &[&str], kind, entry| Match { resource: slot(path), kind, entry };
        assert_eq!(
            set.matched,
            [
                matched(&["o", "p", "m"], ResourceKind::Dir, MintEntry::Enumerated),
                matched(&["r", "s", "m"], ResourceKind::Dir, MintEntry::Enumerated),
                matched(&["x", "y", "log"], ResourceKind::Dir, MintEntry::Appeared),
                matched(&["x", "y", "w"], ResourceKind::Dir, MintEntry::Appeared),
                matched(&["x", "y", "z.txt"], ResourceKind::File, MintEntry::Appeared),
            ],
        );
        assert_eq!(
            [at(&["early.txt"]), at(&["sealed"]), at(&["x", "y", "w", "deep"])],
            [None; 3],
            "what is passed by gets no slot",
        );
        assert!(
            !set.certifies_absent(&tree, kept),
            "nothing is certified beneath a denied directory",
        );
        assert!(!set.certifies_absent(&tree, slot(&["x", "y", "log"])));
        let y = slot(&["x", "y"]);
        let gone = tree.ensure_child(y, "gone").expect("live y");
        assert!(set.certifies_absent(&tree, gone), "a listing answers for a name it lacks");
    }
}
