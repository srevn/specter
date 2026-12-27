//! A slot of the [`crate::tree::Tree`], and the keys of the claims on its watch.
//!
//! A slot's fields are the Tree's: each is written only by the route that keeps an index in step
//! with it, and a write anywhere else corrupts the Tree.

use compact_str::CompactString;
use smallvec::SmallVec;
use specter_core::{ClassSet, FsEvent, ResourceId, WatchId};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

/// The key of one claim in a Resource's claims map, whose value is the claim's mask, the classes
/// the per-Resource union folds: the watch that holds it, and the role it claims in. A watch holds
/// at most one claim of each role on one Resource.
///
/// The key carries the holder, so a claim is let go by its key alone, and who claims a slot is read
/// off the map.
///
/// The variants' order is the order a slot's claims are told in, an anchor's before a prefix's
/// ([`crate::Engine::claims`]): swapped, a hold and a stand's move that meet in one answer ask for
/// a directory again.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) enum ClaimKey {
    /// The watch's own anchor ([`crate::watch::Seat::anchor`]): held, or, on a watch that holds no
    /// anchor, awaiting the answer that holds it — inside a step's round alone. Mask is the watch's
    /// ([`crate::watch::Seat::events`]).
    Anchor(WatchId),
    /// A directory of the watch's path above its anchor: the one it stands on
    /// ([`crate::watch::WatchState::prefix`]), where it waits for the path below or hears its
    /// anchor's name come and go; or one it would stand on, awaiting the answer that says so — inside
    /// a step's round alone. Mask is `STRUCTURE`.
    Prefix(WatchId),
    /// The watch's view lists the entry at this Resource, below its anchor, and the commit that
    /// showed it asked for this slot's watch. Mask is the classes of the watch's that the entry can
    /// say, or none for a mount point, which is watched for its departure alone.
    Entry(WatchId),
}

impl ClaimKey {
    /// The watch whose claim it is.
    #[must_use]
    pub(crate) const fn holder(self) -> WatchId {
        match self {
            Self::Anchor(watch) | Self::Prefix(watch) | Self::Entry(watch) => watch,
        }
    }

    /// Whether its holder reads the slot's own entry: an anchor's does, by its watch's reads, and
    /// an entry's, by the walk that lists it. A prefix's holder looks at the names below it.
    pub(super) const fn reads(self) -> bool {
        matches!(self, Self::Anchor(_) | Self::Entry(_))
    }

    /// Whether its holder reads the slot's entry before its watch is asked for: an entry's does, by
    /// the walk whose commit claims it. An anchor's read follows its watch.
    pub(super) const fn reads_first(self) -> bool {
        matches!(self, Self::Entry(_))
    }

    /// What its holder, which asked for `mask`, hears of `event`, said of the object the slot's watch
    /// is on: of a change its own classes, for the watch says those of every claim there; and the
    /// object's going where the claim is an entry's, unless it asked for a file's attributes alone,
    /// which a going is none of.
    ///
    /// An entry's going is told each time it is said: where an ask finds the name empty first, that
    /// finding may be folded into a run, and the event is not ([`crate::watch::NoteOrigin`]). To a
    /// claim on its holder's path, the anchor's or the one above it, a going is the slot's news,
    /// told once until an answer says otherwise ([`crate::Engine::depart`]): told each time, the
    /// watch would look down its path at the going of an object that had left its name already, and
    /// run on what its own command had put there since.
    pub(crate) fn hears_as(self, mask: ClassSet, event: FsEvent) -> Option<FsEvent> {
        match (self, event) {
            (_, FsEvent::Changed(classes)) => FsEvent::changed(classes & mask),
            (Self::Entry(_), FsEvent::Gone(_)) if mask != ClassSet::METADATA => Some(event),
            (_, FsEvent::Gone(_)) => None,
        }
    }
}

#[derive(Debug)]
pub(crate) struct Resource {
    pub(super) parent: Option<ResourceId>,
    /// This slot's own path segment — the second half of the `(parent, segment)` identity. Owned
    /// outright and **write-once**: set in `Resource::new`, never reparented (a rename mints a fresh
    /// slot under a new `ResourceId`; the chain is append-only). The parent's `children` map holds
    /// an equal key — the duplication is the intrusive-tree trade-off that buys O(1) self-naming
    /// ([`crate::tree::Tree::name`]) without a reverse parent-map scan, and it is bounded by the
    /// live-slot count: the segment dies with the slot, so there is no second arena to keep in
    /// lockstep.
    pub(super) segment: CompactString,
    /// Path from the root chain down to this slot, materialised once at construction.
    /// **Function-of-data, by construction**: the equality `path == join(root..=self segments)` holds
    /// because `(parent, segment)` are write-once — set only in [`Resource::new`] and never
    /// reparented (a rename mints a fresh slot under a new `ResourceId`; the chain is append-only).
    /// So `path` cannot drift from the chain it projects.
    ///
    /// `Arc<Path>` so every reader ([`crate::tree::Tree::path_of`], the engine's probe / watch
    /// emission) is an `Arc::clone` refcount bump — never a parent-walk or re-allocation — and the
    /// same allocation ships read-only across the engine→sensor actor boundary.
    pub(super) path: Arc<Path>,
    /// Direct children keyed by segment string. Each key equals the child's own `segment`. `BTreeMap`
    /// ⇒ iteration is lexicographic by segment — deterministic and local to this directory, with no
    /// dependency on global Tree attach history.
    pub(super) children: BTreeMap<CompactString, ResourceId>,
    /// The watches anchored at this slot, in attach order, and the number of each run kept past its
    /// watch here until it ends. Written by the Tree's edges alone
    /// ([`crate::tree::Tree::attach_watch`], [`crate::tree::Tree::detach_watch`]). Inline cap 1
    /// covers the typical case: most Resources have at most one watch anchored at them.
    pub(super) anchored: SmallVec<[WatchId; 1]>,
    /// The claims on this slot's watch, each beside its mask: what the watch is asked for is their
    /// union ([`Self::events_union`]), and who is told what it says is read off them. Written by
    /// the Tree's edges alone ([`crate::tree::Tree::claim`], [`crate::tree::Tree::release`]).
    pub(super) claims: BTreeMap<ClaimKey, ClassSet>,
}

impl Resource {
    pub(super) fn new(parent: Option<ResourceId>, segment: CompactString, path: Arc<Path>) -> Self {
        Self {
            parent,
            segment,
            path,
            children: BTreeMap::new(),
            anchored: SmallVec::new(),
            claims: BTreeMap::new(),
        }
    }

    /// Whether anything holds this slot: a child, a watch anchored at it or a run kept past its watch
    /// there, or a claim on the slot's watch. [`crate::tree::Tree::try_reap`] removes a slot below
    /// `/` iff this is `false`, and nothing else removes one. No step leaves a slot below `/` that
    /// nothing holds: each maker ([`crate::tree::Tree::ensure_child`]) holds what it makes before
    /// its step ends, and each holder that lets go of one reaps it.
    ///
    /// No one of the three stands for the others: a Pending watch's anchor is held by the watch alone
    /// until its path is on disk, and by its child alone a slot between that anchor and its prefix,
    /// or that of a directory whose files a view claims under a mask that hears no listing.
    #[must_use]
    pub(super) fn is_held(&self) -> bool {
        !self.children.is_empty() || !self.anchored.is_empty() || !self.claims.is_empty()
    }

    /// Whether a claim leans on this slot's watch — not whether the watch is on the object under
    /// the slot's name, which is the Tree's to say ([`crate::tree::Tree::bound`]).
    #[must_use]
    pub(crate) fn is_claimed(&self) -> bool {
        !self.claims.is_empty()
    }

    /// Whether this slot's watch is claimed for a regular file that views list, and for nothing else:
    /// each claim there is an entry's, for a class that a file's own watch says ([`ClassSet`]). A
    /// file that is a watch's own path is claimed as that path, and a mount point for no class.
    #[must_use]
    pub(crate) fn is_claimed_as_file(&self) -> bool {
        self.is_claimed()
            && self.claims.iter().all(|(key, mask)| {
                matches!(key, ClaimKey::Entry(_))
                    && mask.intersects(ClassSet::CONTENT | ClassSet::METADATA)
            })
    }

    /// OR-fold of every claim's `ClassSet` mask — the per-Resource events mask the sensor is asked
    /// to watch the slot for. `ClassSet::EMPTY` when the Resource has no claims.
    #[must_use]
    pub(crate) fn events_union(&self) -> ClassSet {
        self.claims.values().copied().fold(ClassSet::EMPTY, |a, b| a | b)
    }

    /// Whether the claims ask for each class of `mask`, between them: what a claim asks as it comes
    /// and as it goes. A class is looked for until one claim asks for it, so where a thousand watches
    /// stand on one directory the first answers for each of them, and the union would read them all.
    #[must_use]
    pub(super) fn asks_for(&self, mask: ClassSet) -> bool {
        mask.classes().all(|class| self.claims.values().any(|asked| asked.contains(class)))
    }

    /// Materialised path from the root chain to this slot. `Arc::clone` at the call site is a
    /// refcount bump — the join was paid once at construction. See the field rustdoc for the
    /// by-construction invariant.
    #[must_use]
    pub(crate) const fn path(&self) -> &Arc<Path> {
        &self.path
    }

    /// Read-only view of the per-Resource claims map, which the Tree's edges write
    /// ([`crate::tree::Tree::claim`], [`crate::tree::Tree::release`]).
    #[must_use]
    pub(crate) const fn claims(&self) -> &BTreeMap<ClaimKey, ClassSet> {
        &self.claims
    }
}

#[cfg(test)]
mod tests {
    use super::{ClaimKey, ClassSet, Resource};
    use compact_str::CompactString;
    use specter_core::testkit::key;
    use specter_core::{Departure, FsEvent, ResourceId, WatchId};

    fn dummy_segment() -> CompactString {
        CompactString::const_new("seg")
    }

    fn dummy_path() -> std::sync::Arc<std::path::Path> {
        std::sync::Arc::from(std::path::Path::new(""))
    }

    /// A claim a row, by its role and the classes it asked for: what it hears of a change in each
    /// class and in both of a file's, and whether it hears the object go.
    #[test]
    fn a_claim_hears_what_it_asked_for() {
        let watch = WatchId::default();
        let [anchor, prefix, entry] =
            [ClaimKey::Anchor, ClaimKey::Prefix, ClaimKey::Entry].map(|key| key(watch));
        let [none, structure, content, metadata] =
            [ClassSet::EMPTY, ClassSet::STRUCTURE, ClassSet::CONTENT, ClassSet::METADATA];
        let both = content | metadata;
        let gone = FsEvent::Gone(Departure::Removed);
        for (claim, mask, heard, hears_going) in [
            (entry, structure, [structure, none, none, none], true),
            (entry, content, [none, content, none, content], true),
            (entry, both, [none, content, metadata, both], true),
            // A file's going is none of its attributes'.
            (entry, metadata, [none, none, metadata, metadata], false),
            // A mount point's, which asks for no class: to hear it go is all it is for.
            (entry, none, [none; 4], true),
            // On the watch's path the object's going is the slot's news.
            (anchor, structure | content, [structure, content, none, content], false),
            (anchor, none, [none; 4], false),
            (prefix, structure, [structure, none, none, none], false),
        ] {
            let changes = [structure, content, metadata, both]
                .map(|classes| claim.hears_as(mask, FsEvent::Changed(classes)));
            assert_eq!(changes, heard.map(FsEvent::changed), "{claim:?} for {mask:?}");
            let going = claim.hears_as(mask, gone);
            assert_eq!(going, hears_going.then_some(gone), "{claim:?} for {mask:?}");
        }
    }

    /// A slot is claimed as a file where each claim on it is a listed file's: not where one is a
    /// directory's or a mount point's, nor where one is of a watch's own path, whatever it asks for.
    #[test]
    fn a_slot_is_claimed_as_a_file_where_each_claim_is_a_listed_files() {
        let [anchor, entry, other] =
            [ClaimKey::Anchor(key(1)), ClaimKey::Entry(key(2)), ClaimKey::Entry(key(3))];
        let [none, structure, content, metadata] =
            [ClassSet::EMPTY, ClassSet::STRUCTURE, ClassSet::CONTENT, ClassSet::METADATA];
        for (claims, is_claimed_as_file) in [
            (&[(entry, content)][..], true),
            (&[(entry, metadata)], true),
            (&[(entry, content), (other, metadata)], true),
            (&[(entry, structure)], false),
            (&[(entry, none)], false),
            (&[(entry, content), (other, structure)], false),
            (&[(entry, content), (anchor, content)], false),
            (&[], false),
        ] {
            let mut resource = Resource::new(None, dummy_segment(), dummy_path());
            resource.claims.extend(claims.iter().copied());
            assert_eq!(resource.is_claimed_as_file(), is_claimed_as_file, "{claims:?}");
        }
    }

    #[test]
    fn fresh_resource_is_held_by_nothing() {
        let resource = Resource::new(None, dummy_segment(), dummy_path());
        assert!(!resource.is_held());
    }

    #[test]
    fn held_when_children_present() {
        let mut resource = Resource::new(None, dummy_segment(), dummy_path());
        let child_segment = dummy_segment();
        resource.children.insert(child_segment, ResourceId::default());
        assert!(resource.is_held());
    }

    #[test]
    fn held_when_watches_present() {
        let mut resource = Resource::new(None, dummy_segment(), dummy_path());
        resource.anchored.push(WatchId::default());
        assert!(resource.is_held());
    }

    /// Fresh `Resource` carries an empty claims map ⇒ `events_union()` returns `EMPTY`, and no claim
    /// leans on it.
    #[test]
    fn fresh_resource_events_union_is_empty() {
        let resource = Resource::new(None, dummy_segment(), dummy_path());
        assert_eq!(resource.events_union(), ClassSet::EMPTY);
        assert!(!resource.is_claimed());
    }

    /// `events_union()` OR-folds the claims' masks: two claims with disjoint masks produce a union
    /// containing both.
    #[test]
    fn claims_map_yields_union() {
        let mut resource = Resource::new(None, dummy_segment(), dummy_path());
        resource.claims.insert(ClaimKey::Anchor(WatchId::default()), ClassSet::CONTENT);
        // A second `Anchor` from a different watch would normally collide on the slotmap key; use a
        // distinct [`ClaimKey`] variant to keep the test free of slotmap setup boilerplate.
        resource.claims.insert(ClaimKey::Prefix(WatchId::default()), ClassSet::STRUCTURE);
        assert_eq!(resource.events_union(), ClassSet::CONTENT | ClassSet::STRUCTURE);
        assert!(resource.is_claimed());
    }
}
