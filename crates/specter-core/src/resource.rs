//! `Resource` and friends.
//!
//! `Resource` lives inside `Tree`'s `SlotMap`. The structurally load-bearing fields (`parent`,
//! `segment`, `children`, `profiles`) are `pub(crate)`. Mutating any of them outside the routes that
//! maintain the corresponding indices corrupts the Tree. Cross-crate read access is via the accessor
//! methods (`parent()`, `children()`) and, for `profiles`, the Tree's [`crate::Tree::profiles`] and
//! [`crate::Tree::find_profile`]; a slot's own segment string is read through [`crate::Tree::name`]
//! (no standalone `segment()` accessor — the key type is a Tree-internal detail).
//!
//! `kind` is `pub(crate)` — external read sites disagree on what `Unknown` means (pattern bypass vs
//! File-shape vs not-Dir). Forcing reads through [`Resource::kind`] (returns `Option<ResourceKind>`)
//! and [`Resource::kind_or_file`] (collapses Unknown to File-shape) makes that choice explicit at
//! every call site. Writes go through [`crate::Tree::set_kind`].
//!
//! `contributions` is `pub(crate)`: its writers are the Tree's edges alone ([`crate::Tree::claim`],
//! [`crate::Tree::release`]), which keep the slot's mark — whether its watch is bound — in step with
//! it. Read access goes through [`Resource::contributions`], [`Resource::watch_demand`],
//! [`Resource::events_union`] and [`Resource::is_claimed`].
//!
//! `profiles` is the one record of which Profiles a slot anchors: its writers are
//! [`crate::ProfileMap::attach`] and [`crate::ProfileMap::detach`] alone, and it is one of the three
//! structural claimants on [`Resource::has_anchors`].
//!
//! `role` is `pub`; the engine writes it directly. Role is metadata (no refcount edges), so a typed
//! setter would buy nothing.

use crate::ids::{ProfileId, ResourceId};
use crate::snapshot::EntryKind;
use crate::sub::ClassSet;
use compact_str::CompactString;
use smallvec::SmallVec;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

/// Identity of a single contributor to a Resource's contributions map.
///
/// Each `(Resource, ContribKey)` pair holds at most one entry — the value is the contributor's
/// `ClassSet` mask, which the per-Resource union OR-folds for the kqueue / inotify fflags. The
/// variants partition the cross-layer "who claims me" graph by claim role: a Profile holds at most
/// one claim of each kind per Resource (anchor / parent / descent / descendant).
///
/// Each variant carries the owner id so the contribution can be removed by key without re-deriving
/// from owner state — contribution attribution is **data**, not a derivation. The Tree's edges
/// ([`crate::Tree::claim`], [`crate::Tree::release`]) write the map by key; there is no
/// walk-the-registry recompute.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ContribKey {
    /// Profile is anchored at this Resource — `Profile.anchor_claim == AnchorClaim::Held` AND
    /// `Profile.resource == resource`. Mask is `Profile.events`.
    Anchor(ProfileId),
    /// Profile's watch-root parent points at this Resource — `Profile.watch_root_parent ==
    /// Some(resource)`. Mask is `STRUCTURE` (parent-edge watch is for anchor-reappearance detection
    /// only).
    WatchRootParent(ProfileId),
    /// Profile is in `Pending` descent with `current_prefix == resource`. Mask is `STRUCTURE`
    /// (descent prefix watch is for next-segment materialisation only).
    DescentPrefix(ProfileId),
    /// Profile's view lists the entry at this Resource, below its anchor, and the commit that showed
    /// it asked for its watch. Mask is `Profile.events`, or no class for a mount point, which is
    /// watched for its departure alone. Per-resource fan-out is 1-to-N across the snapshot but each
    /// (Resource, Profile) pair contributes at most one entry.
    Descendant(ProfileId),
}

impl ContribKey {
    /// Whether this claim's entry is read before its watch is asked for: a descendant's is, by the
    /// walk whose commit claims it. An anchor's, a parent's and a descent's reads follow their watch.
    pub(crate) const fn reads_first(self) -> bool {
        matches!(self, Self::Descendant(_))
    }
}

#[derive(Debug)]
pub struct Resource {
    pub(crate) parent: Option<ResourceId>,
    /// This slot's own path segment — the second half of the `(parent, segment)` identity. Owned
    /// outright and **write-once**: set in `Resource::new`, never reparented (a rename mints a fresh
    /// slot under a new `ResourceId`; the chain is append-only). The parent's `children` map holds
    /// an equal key — the duplication is the intrusive-tree trade-off that buys O(1) self-naming
    /// ([`crate::Tree::name`]) without a reverse parent-map scan, and it is bounded by the live-slot
    /// count: the segment dies with the slot, so there is no second arena to keep in lockstep.
    pub(crate) segment: CompactString,
    /// Path from the root chain down to this slot, materialised once at construction.
    /// **Function-of-data, by construction**: the equality `path == join(root..=self segments)` holds
    /// because `(parent, segment)` are write-once — set only in [`Resource::new`] and never
    /// reparented (a rename mints a fresh slot under a new `ResourceId`; the chain is append-only).
    /// So `path` cannot drift from the chain it projects.
    ///
    /// `Arc<Path>` so every reader ([`crate::Tree::path_of`], the engine's probe / watch emission)
    /// is an `Arc::clone` refcount bump — never a parent-walk or re-allocation — and the same
    /// allocation ships read-only across the engine→sensor actor boundary.
    pub(crate) path: Arc<Path>,
    /// Direct children keyed by segment string. Each key equals the child's own `segment`. `BTreeMap`
    /// ⇒ iteration is lexicographic by segment — deterministic and local to this directory, with no
    /// dependency on global Tree attach history.
    pub(crate) children: BTreeMap<CompactString, ResourceId>,
    /// The Profiles anchored at this slot, each beside its `config_hash`: a Profile is one per
    /// `(resource, config_hash)`, and this is where the pair is looked up
    /// ([`crate::Tree::find_profile`]). Inline cap 1 covers the typical case: most Resources have
    /// at most one Profile anchored at them; cross-`ScanConfig` sharing on one slot is rare.
    pub(crate) profiles: SmallVec<[(u64, ProfileId); 1]>,
    /// Probed kind of this slot. `ResourceKind::Unknown` is the pre-classification placeholder —
    /// fresh slots created by `Tree::ensure_root` / `Tree::ensure_child` and descent scaffolds start
    /// here. The engine writes the classified kind via [`crate::Tree::set_kind`] once a probe
    /// response or reconcile pass observes the inode; a slot read as a symlink or a special file
    /// stays `Unknown` ([`UnwatchableKind`]), so an attach descends to it rather than taking it for
    /// an anchor or a prefix. Read via [`Resource::kind`] (returns `Option<ResourceKind>`, with
    /// `Unknown` as `None`) or [`Resource::kind_or_file`] (Unknown → File).
    pub(crate) kind: ResourceKind,
    /// Per-Resource map of contributors to the kernel-watch demand. `contributions.len()` is the
    /// refcount; `OR` over the values is the per-Resource events mask passed to the sensor on
    /// `WatchOp::Watch`. Written by the Tree's edges alone ([`crate::Tree::claim`],
    /// [`crate::Tree::release`]).
    ///
    /// **Source of truth.** Coverage and Profile state are never walked to recompute the union; the
    /// map is directly read. Each call site that bumps or releases a contribution passes the explicit
    /// [`ContribKey`], so removal is O(log k) by key, not O(registry).
    pub(crate) contributions: BTreeMap<ContribKey, ClassSet>,
    pub role: ResourceRole,
}

#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ResourceKind {
    File,
    Dir,
    #[default]
    Unknown,
}

/// An entry no watch is put on, and so no kind of slot: a watch witnesses a regular file's bytes or
/// a directory's entries, and these hold neither.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum UnwatchableKind {
    Symlink,
    /// A FIFO, a socket or a device.
    Special,
}

impl TryFrom<EntryKind> for ResourceKind {
    type Error = UnwatchableKind;

    fn try_from(kind: EntryKind) -> Result<Self, UnwatchableKind> {
        match kind {
            EntryKind::File => Ok(Self::File),
            EntryKind::Dir => Ok(Self::Dir),
            EntryKind::Symlink => Err(UnwatchableKind::Symlink),
            EntryKind::Special => Err(UnwatchableKind::Special),
        }
    }
}

impl ResourceKind {
    /// File-shape for a slot not yet classified: [`Self::Unknown`] collapses to [`Self::File`].
    #[must_use]
    pub const fn effective(self) -> Self {
        match self {
            Self::Unknown => Self::File,
            other => other,
        }
    }
}

#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ResourceRole {
    #[default]
    User,
    WatchRootParent,
    DescentScaffold,
}

impl Resource {
    pub(crate) fn new(
        parent: Option<ResourceId>, segment: CompactString, role: ResourceRole, path: Arc<Path>,
    ) -> Self {
        Self {
            parent,
            segment,
            path,
            children: BTreeMap::new(),
            profiles: SmallVec::new(),
            kind: ResourceKind::Unknown,
            contributions: BTreeMap::new(),
            role,
        }
    }

    /// Slot retention rule: `Tree::try_reap` removes the slot iff this returns `false`.
    ///
    /// Retention is **structural** — a slot stays alive while *something* claims it. Three canonical
    /// claimants:
    ///
    /// - `children` — a descendant slot's `parent` edge points here.
    /// - `profiles` — one or more Profiles are anchored at this slot.
    /// - `contributions` — at least one [`ContribKey`] entry holds a kernel-watch demand here
    ///   (Profile anchor / parent / descent / descendant).
    ///
    /// [`ResourceRole`] is **metadata, not retention**. The role tag records *what* the slot is (User
    /// anchor / watch-root parent / descent scaffold) for diagnostic clarity; whether the slot
    /// *survives* is a question for the structural claimants above. The canonical retention question
    /// is "does any owner still hold this slot?", and the contributions map (in lockstep with owner
    /// state through the Tree's edges) answers it directly.
    ///
    /// **Why all three fields, not just contributions.** The two back-ref vectors (`children`,
    /// `profiles`) describe live ownership *without* implying a kernel-watch demand: a Pending
    /// Profile's User-roled leaf carries `profiles` but no contribution at the leaf (the leaf's only
    /// contribution arrives at materialization); a non-leaf descent scaffold carries `children` but
    /// no contribution of its own (its descent contribution belongs to its deepest-existing
    /// descendant). The union of all three is "anything reaches into this slot from somewhere."
    #[must_use]
    pub fn has_anchors(&self) -> bool {
        !self.children.is_empty() || !self.profiles.is_empty() || !self.contributions.is_empty()
    }

    /// Number of distinct contributors holding watch-demand at this Resource. Derived from
    /// [`Self::contributions`]; `0` ⇔ no claim leans on the slot.
    ///
    /// Callers comparing `> 0` should prefer [`Self::is_claimed`] for clarity; the numeric accessor
    /// exists for tests and diagnostic logs that quote the count.
    #[must_use]
    pub fn watch_demand(&self) -> u32 {
        // Typical fan-out is single-digit; cast is safe well below `u32::MAX`. Saturating cast as
        // defence-in-depth.
        u32::try_from(self.contributions.len()).unwrap_or(u32::MAX)
    }

    /// Whether a claim leans on this slot's watch — not whether the watch is on the object under
    /// the slot's name, which the Tree marks ([`crate::Tree::claim`]).
    #[must_use]
    pub fn is_claimed(&self) -> bool {
        !self.contributions.is_empty()
    }

    /// True iff this slot has been **observed on disk** — its [`kind`](Self::kind) was classified
    /// by a real observation (a descent advance, a probe graft, or a reconciler entry), or a live
    /// claimant leans on it ([`is_claimed`](Self::is_claimed): a claimer only installs on a slot it
    /// believes real).
    ///
    /// Distinguishes a slot that merely *exists in the Tree* from one that exists *on disk*. The
    /// two diverge for `DescentScaffold` slots: [`crate::Tree::ensure_path`] eagerly mints an
    /// attach's whole path — anchor included — so a `Pending` Profile can hold a stable anchor id
    /// while its path is still descending, and those intermediate scaffolds may never be confirmed
    /// on disk. A parked Profile's leftover descent chain is the canonical case: its slots linger
    /// (held by the Profile's anchor back-ref and the chain's child edges) with `kind == Unknown`
    /// and no contribution, so this predicate reads `false` for them and `true` once a probe /
    /// reconcile makes the slot real.
    ///
    /// The sole consumer is the engine's attach-time descent-prefix resolution: the deepest
    /// *disk-observed* ancestor is the descent prefix, so a re-attach over a never-observed scaffold
    /// chain descends (disk-honest) rather than fabricating a baseline and watching a disk-absent
    /// path.
    #[must_use]
    pub fn is_disk_observed(&self) -> bool {
        self.kind().is_some() || self.is_claimed()
    }

    /// OR-fold of every contributor's `ClassSet` mask — the per-Resource events mask the sensor sees
    /// on `WatchOp::Watch`. `ClassSet::EMPTY` when the Resource has no contributors.
    ///
    /// The fold is O(k) over the contributions map; k is bounded by typical multi-Profile fan-out
    /// (single-digit).
    #[must_use]
    pub fn events_union(&self) -> ClassSet {
        self.contributions.values().copied().fold(ClassSet::EMPTY, |a, b| a | b)
    }

    #[must_use]
    pub const fn parent(&self) -> Option<ResourceId> {
        self.parent
    }

    /// Materialised path from the root chain to this slot. `Arc::clone` at the call site is a
    /// refcount bump — the join was paid once at construction. See the field rustdoc for the
    /// by-construction invariant.
    #[must_use]
    pub const fn path(&self) -> &Arc<Path> {
        &self.path
    }

    #[must_use]
    pub const fn children(&self) -> &BTreeMap<CompactString, ResourceId> {
        &self.children
    }

    /// Probed kind of this slot. `None` means the slot has not yet been classified — a descent prefix
    /// placeholder, a freshly-`ensure`'d slot before the first probe response, or a slot whose name
    /// a symlink or a special file holds. Consumers must explicitly handle the unprobed case.
    ///
    /// Use [`Resource::kind_or_file`] where an unclassified slot reads as File-shape.
    #[must_use]
    pub const fn kind(&self) -> Option<ResourceKind> {
        match self.kind {
            ResourceKind::File => Some(ResourceKind::File),
            ResourceKind::Dir => Some(ResourceKind::Dir),
            ResourceKind::Unknown => None,
        }
    }

    /// Probed kind, with the unprobed case collapsed to [`ResourceKind::File`]
    /// ([`ResourceKind::effective`]).
    #[must_use]
    pub const fn kind_or_file(&self) -> ResourceKind {
        self.kind.effective()
    }

    /// Read-only view of the per-Resource contributions map, which the Tree's edges write
    /// ([`crate::Tree::claim`], [`crate::Tree::release`]).
    #[must_use]
    pub const fn contributions(&self) -> &BTreeMap<ContribKey, ClassSet> {
        &self.contributions
    }
}

#[cfg(test)]
mod tests {
    use super::{ClassSet, ContribKey, Resource, ResourceKind, ResourceRole};
    use crate::ids::{ProfileId, ResourceId};
    use compact_str::CompactString;

    fn dummy_segment() -> CompactString {
        CompactString::const_new("seg")
    }

    fn dummy_path() -> std::sync::Arc<std::path::Path> {
        std::sync::Arc::from(std::path::Path::new(""))
    }

    /// Role is metadata; a fresh slot with no children, no profiles, and no contributions has no
    /// anchors regardless of its role tag.
    #[test]
    fn fresh_resource_has_no_anchors_regardless_of_role() {
        for role in
            [ResourceRole::User, ResourceRole::WatchRootParent, ResourceRole::DescentScaffold]
        {
            let resource = Resource::new(None, dummy_segment(), role, dummy_path());
            assert!(
                !resource.has_anchors(),
                "role-only retention was dropped; fresh {role:?} slot is not anchored",
            );
        }
    }

    #[test]
    fn anchored_when_children_present() {
        let mut resource = Resource::new(None, dummy_segment(), ResourceRole::User, dummy_path());
        let child_segment = dummy_segment();
        resource.children.insert(child_segment, ResourceId::default());
        assert!(resource.has_anchors());
    }

    #[test]
    fn anchored_when_profiles_present() {
        let mut resource = Resource::new(None, dummy_segment(), ResourceRole::User, dummy_path());
        resource.profiles.push((42, ProfileId::default()));
        assert!(resource.has_anchors());
    }

    /// `is_disk_observed` is the disk-honest test the engine's attach-time prefix resolution uses
    /// to separate a slot that exists on disk from a bare Tree scaffold. It reads `true` on either
    /// disjunct — a classified `kind` OR a live claim — and `false` on a never-observed scaffold
    /// (the `ensure_path` residue). The claim disjunct is what keeps a claimed-but-unprobed slot
    /// (`Unknown` kind, e.g. a descent prefix) on the observed side; a profile back-ref alone does
    /// not (it is not a disk signal).
    #[test]
    fn is_disk_observed_reads_kind_or_claim_not_bare_existence() {
        // Never-observed scaffold: Unknown kind, no contribution. The bug F-MED-3 closed treated
        // this as pre-existing.
        let mut scaffold =
            Resource::new(None, dummy_segment(), ResourceRole::DescentScaffold, dummy_path());
        assert!(!scaffold.is_disk_observed(), "Unknown + unclaimed ⇒ not disk-observed");

        // A profile back-ref (the parked anchor's retention) is not a disk signal on its own.
        scaffold.profiles.push((7, ProfileId::default()));
        assert!(
            !scaffold.is_disk_observed(),
            "a profile back-ref is retention, not a disk observation"
        );

        // The claim disjunct: a contribution (e.g. a descent prefix's) marks the slot observed even
        // while its kind is still Unknown — the load-bearing FS-root-as-prefix case.
        scaffold
            .contributions
            .insert(ContribKey::DescentPrefix(ProfileId::default()), ClassSet::STRUCTURE);
        assert!(scaffold.is_disk_observed(), "a live claim ⇒ disk-observed even at Unknown kind");

        // The kind disjunct, in isolation: a classified slot with no claim is observed.
        let mut classified = Resource::new(None, dummy_segment(), ResourceRole::User, dummy_path());
        classified.kind = ResourceKind::Dir;
        assert!(!classified.is_claimed());
        assert!(
            scaffold.is_disk_observed() && classified.is_disk_observed(),
            "classified kind ⇒ disk-observed"
        );
    }

    #[test]
    fn defaults_for_kind_and_role() {
        assert_eq!(ResourceKind::default(), ResourceKind::Unknown);
        assert_eq!(ResourceRole::default(), ResourceRole::User);
    }

    #[test]
    fn effective_kind_collapses_unknown_to_file() {
        assert_eq!(ResourceKind::Unknown.effective(), ResourceKind::File);
        assert_eq!(ResourceKind::File.effective(), ResourceKind::File);
        assert_eq!(ResourceKind::Dir.effective(), ResourceKind::Dir);
    }

    /// Fresh `Resource` carries an empty contributions map ⇒ `events_union()` returns `EMPTY` and
    /// `watch_demand()` returns `0`.
    #[test]
    fn fresh_resource_events_union_is_empty() {
        let resource = Resource::new(None, dummy_segment(), ResourceRole::User, dummy_path());
        assert_eq!(resource.events_union(), ClassSet::EMPTY);
        assert_eq!(resource.watch_demand(), 0);
        assert!(!resource.is_claimed());
    }

    /// `watch_demand()` counts distinct contributors; `events_union()` OR-folds their masks. Two
    /// contributors with disjoint masks produce a union containing both.
    #[test]
    fn contributions_map_yields_count_and_union() {
        let mut resource = Resource::new(None, dummy_segment(), ResourceRole::User, dummy_path());
        resource.contributions.insert(ContribKey::Anchor(ProfileId::default()), ClassSet::CONTENT);
        // A second `Anchor` from a different Profile would normally collide on the slotmap key; use
        // a distinct [`ContribKey`] variant to keep the test free of slotmap setup boilerplate.
        resource
            .contributions
            .insert(ContribKey::WatchRootParent(ProfileId::default()), ClassSet::STRUCTURE);
        assert_eq!(resource.watch_demand(), 2);
        assert_eq!(resource.events_union(), ClassSet::CONTENT | ClassSet::STRUCTURE);
        assert!(resource.is_claimed());
    }
}
