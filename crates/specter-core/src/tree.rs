//! `Tree` — the slots of watched paths, the claims on each slot's watch, and whether that watch is
//! bound: on the object under the slot's name.
//!
//! `Tree` is a **single-arena** structure: a generational `SlotMap` of `Resource`s plus a flat
//! `roots: Vec`. Each `Resource` owns its `segment` string outright, so there is no second store to
//! keep in lockstep with the slotmap — a slot's identity and its name live and die together, and
//! the only growth class is bounded by the live-slot count.
//!
//! Identity model: `(parent, segment)` is the slot. The same `(parent, segment)` always returns the
//! same `ResourceId`. Recreation at a slot something still holds reuses the id; a reaped slot mints
//! a fresh id on the next `ensure_root` / `ensure_child`.
//!
//! The public API is `&str`-keyed; segment lookups are allocation-free (`CompactString:
//! Borrow<str>`), and a segment string is materialised only when a slot is actually created.

use crate::ids::{ProfileId, ResourceId};
use crate::resource::{ContribKey, Resource, ResourceRole};
use crate::snapshot::ResourceKind;
use crate::sub::ClassSet;
use compact_str::CompactString;
use slotmap::SlotMap;
use smallvec::SmallVec;
use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

/// Synthetic segment representing the filesystem root `/`.
///
/// Every absolute attach stands under the one root slot of this name ([`Tree::ensure_path`]), so
/// descents have a guaranteed-existing starting ancestor, and every slot's path is absolute
/// ([`Tree::path_of`]): the root's is this segment's own, and each slot's below it its parent's with
/// its segment pushed. The constant lives in [`Tree`] rather than in the engine because the
/// path-parsing invariant it anchors is Tree-shape, not engine-lifecycle.
pub const FS_ROOT_SEGMENT: &str = "/";

/// Why [`Tree::parse_attach_path`] refused a path.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum AttachPathError {
    /// The path is not absolute ([`Path::is_absolute`]), an empty one included.
    NonAbsolute,
    /// At least one path segment is not valid UTF-8. The Tree's segment store is `&str`-keyed;
    /// non-UTF-8 segments are unrepresentable.
    NonUtf8,
    /// A `Component::Normal` payload that is the empty string, which [`Path::components`] never
    /// yields: no path reaches it.
    EmptyComponent,
    /// A `..` component, which the Tree's `(parent, segment)` identity cannot navigate: a caller
    /// canonicalises before it attaches. A `.` is never one: [`Path::components`] drops each `.` of
    /// an absolute path, so `/a/./b` parses as `/a/b`.
    NonCanonical,
    /// `Component::Prefix(_)` — a Windows path prefix (e.g. `C:`), which `Path::components` yields
    /// only on Windows: no target the workspace builds reaches it.
    WindowsPrefix,
}

impl AttachPathError {
    /// Static operator-facing message paired with each rejection variant. A stable contract: the
    /// engine's [`crate::Diagnostic::AttachPathInvalid`] hint quotes these strings verbatim.
    #[must_use]
    pub const fn hint(self) -> &'static str {
        match self {
            Self::NonAbsolute => "path must be absolute (engine requires fully-qualified paths)",
            Self::NonUtf8 => "non-UTF-8 path segment (engine requires UTF-8)",
            Self::EmptyComponent => "empty path segment",
            Self::NonCanonical => "non-canonical attach path (`..`); canonicalize before attach",
            Self::WindowsPrefix => "Windows path prefix not supported",
        }
    }
}

/// An attach path the Tree can hold: the segments below the filesystem root, root down.
///
/// [`Tree::parse_attach_path`] is its one producer — the field is private — so a reader takes each
/// segment as a slot's name without checking it again: a non-empty UTF-8 name holding no separator,
/// never `.` or `..`. `/` itself holds none.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TreePath {
    segments: Vec<CompactString>,
}

impl TreePath {
    /// The segments below [`FS_ROOT_SEGMENT`], root down.
    #[must_use]
    pub fn segments(&self) -> &[CompactString] {
        &self.segments
    }
}

/// Why a claimed slot's watch is not taken to be on the object under its name.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum UnboundReason {
    /// The watched object left its name — a departure note, an ask that found nothing there — or an
    /// overflow lost word of it ([`Tree::reask`]): the commit that still shows the entry asks again.
    Departed,
    /// The sensor could not put the watch on the name's object.
    Refused,
}

/// What the sensor is owed once a claim lets go of a slot's watch ([`Tree::release`]).
#[must_use]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Release {
    /// Nothing: the claim was not held, the union stands, or the slot is unbound.
    Unchanged,
    /// The union narrowed on a bound slot: the watch is asked for with it.
    Narrowed(ClassSet),
    /// No claim is left: the watch goes, whatever object it is on.
    Emptied,
}

#[derive(Debug, Default)]
pub struct Tree {
    resources: SlotMap<ResourceId, Resource>,
    roots: Vec<ResourceId>,
    /// The claimed slots whose watch is not taken to be on the object under their name, by why. A
    /// claimed slot absent from it is bound; a slot no claim holds is never in it.
    unbound: BTreeMap<ResourceId, UnboundReason>,
}

impl Tree {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Parse an absolute, UTF-8 attach path into a validated [`TreePath`]: its normal components.
    /// `Component::RootDir` yields none: the root is the one slot every absolute attach shares
    /// ([`FS_ROOT_SEGMENT`]).
    ///
    /// **Why on [`Tree`].** The validated invariants — root-anchored, segment shape — are Tree-shape
    /// invariants, not engine-lifecycle invariants. The parser lives next to the type that consumes
    /// the result (`Tree::ensure_child`, `Tree::find`) so a future core-side path constructor can
    /// produce `TreePath`s without borrowing engine code.
    pub fn parse_attach_path(path: &Path) -> Result<TreePath, AttachPathError> {
        if !path.is_absolute() {
            return Err(AttachPathError::NonAbsolute);
        }

        // Single upfront UTF-8 check on the whole path. On Unix, `Path::to_str` returns `Some` iff
        // every byte is valid UTF-8; a `Some` result means every `Component::Normal`'s byte-slice
        // is also UTF-8. The loop body's `to_str().expect(...)` is sound under this precondition.
        if path.to_str().is_none() {
            return Err(AttachPathError::NonUtf8);
        }

        let mut segments: Vec<CompactString> = Vec::new();
        for component in path.components() {
            match component {
                Component::RootDir => {}
                Component::Normal(segment) => {
                    let name = segment.to_str().expect("path UTF-8 verified above");
                    if name.is_empty() {
                        return Err(AttachPathError::EmptyComponent);
                    }
                    segments.push(CompactString::from(name));
                }
                Component::CurDir | Component::ParentDir => {
                    return Err(AttachPathError::NonCanonical);
                }
                Component::Prefix(_) => {
                    return Err(AttachPathError::WindowsPrefix);
                }
            }
        }

        Ok(TreePath { segments })
    }

    /// Walk `path` down from the filesystem root's slot ([`FS_ROOT_SEGMENT`]), ensuring each segment,
    /// and return its leaf's slot. A slot above the leaf defaults to
    /// [`ResourceRole::DescentScaffold`] on creation; the leaf takes `leaf_role`. Existing slots'
    /// roles are preserved (role-on-creation contract).
    pub fn ensure_path(&mut self, path: &TreePath, leaf_role: ResourceRole) -> ResourceId {
        let Some((leaf, above)) = path.segments.split_last() else {
            return self.ensure_root(FS_ROOT_SEGMENT, leaf_role);
        };
        let mut parent = self.ensure_root(FS_ROOT_SEGMENT, ResourceRole::DescentScaffold);
        for segment in above {
            parent = self
                .ensure_child(parent, segment, ResourceRole::DescentScaffold)
                .expect("a slot this walk ensured");
        }
        self.ensure_child(parent, leaf, leaf_role).expect("a slot this walk ensured")
    }

    /// Promote a `DescentScaffold`-roled slot to `new_role`. No-op if the slot is already `User` /
    /// `WatchRootParent` (preserves the existing role — never demote a real role to its scaffold
    /// origin) or if the slot is stale.
    ///
    /// Captures the common attach pattern: a slot that came from `ensure_path` as a scaffold has
    /// now acquired a real purpose (anchor of a User Profile, or parent of one) — flip its tag for
    /// diagnostic clarity.
    ///
    /// Role is metadata: retention runs through the structural claimants on [`Resource::has_anchors`]
    /// (`children`, `profiles`, `contributions`), so the tag mutation is observer-only. The helper
    /// exists to keep the four-line "get + role-match + role-write" idiom from drifting across call
    /// sites.
    pub fn promote_scaffold(&mut self, id: ResourceId, new_role: ResourceRole) {
        if let Some(resource) = self.resources.get_mut(id)
            && matches!(resource.role, ResourceRole::DescentScaffold)
        {
            resource.role = new_role;
        }
    }

    /// Set the probed kind on the slot, from a read that has just observed its inode and classified
    /// it. No-op for stale `id`. Mirrors the `Resource.kind` field's `pub(crate)` visibility (see
    /// the rustdoc on [`crate::Resource`]).
    pub fn set_kind(&mut self, id: ResourceId, kind: ResourceKind) {
        if let Some(resource) = self.resources.get_mut(id) {
            resource.kind = kind;
        }
    }

    /// Path of a freshly-created child: the parent's materialised path with `segment` pushed. The
    /// parent's is the join of its segments from the root down, so the child's is too.
    fn build_child_path(parent_path: &Path, segment: &str) -> Arc<Path> {
        // Sized once: pushed onto a copy of the parent's path, the separator grows the buffer and
        // the segment may again (std `path.rs PathBuf::_push`).
        let mut path = PathBuf::with_capacity(parent_path.as_os_str().len() + 1 + segment.len());
        path.push(parent_path);
        path.push(segment);
        Arc::from(path.as_path())
    }

    /// Get-or-create a root-level Resource. Idempotent on `segment`; `role` applies only on creation.
    /// Infallible — a root has no parent to be stale against.
    pub fn ensure_root(&mut self, segment: &str, role: ResourceRole) -> ResourceId {
        if let Some(id) = self.find_root(segment) {
            return id;
        }
        // Slot creation is the only place the segment string is materialised; the idempotent hit
        // above keys on `&str`.
        let path = Arc::from(Path::new(segment));
        let id =
            self.resources.insert(Resource::new(None, CompactString::from(segment), role, path));
        self.roots.push(id);
        id
    }

    /// Get-or-create a Resource at `(parent, segment)`. Idempotent; `role` applies only on creation.
    /// `None` iff `parent` doesn't name a live slot (reaped, never-existed, or the slotmap null key
    /// `ResourceId::default()`).
    ///
    /// Production callers `.expect()` the answer with a panic message pinning whichever structural
    /// invariant keeps `parent` alive. The stale-parent check and the idempotent existing-child hit
    /// both run before any segment string is materialised, so a faulted or idempotent call neither
    /// allocates nor mutates the Tree.
    #[must_use]
    pub fn ensure_child(
        &mut self, parent: ResourceId, segment: &str, role: ResourceRole,
    ) -> Option<ResourceId> {
        let parent_resource = self.resources.get(parent)?;
        if let Some(child) = parent_resource.children.get(segment).copied() {
            return Some(child);
        }
        // Slot creation — the only place the segment string is materialised. The key cannot borrow
        // the slot's own `segment` (self-referential), so the name is copied twice: each copy is a
        // heap allocation where the name is past `CompactString`'s 24 inline bytes, as nearly every
        // name of a media library is.
        let key = CompactString::from(segment);
        let path = Self::build_child_path(&parent_resource.path, segment);
        let id = self.resources.insert(Resource::new(Some(parent), key.clone(), role, path));
        self.resources[parent].children.insert(key, id);
        Some(id)
    }

    /// Look up a Resource at `(parent, segment)`. Returns `None` when no slot exists there — never
    /// created, or created and since reaped. The lookup is allocation-free: `segment: &str` keys
    /// the `BTreeMap<CompactString, _>` directly via `CompactString: Borrow<str>`.
    #[must_use]
    pub fn find(&self, parent: Option<ResourceId>, segment: &str) -> Option<ResourceId> {
        match parent {
            Some(parent) => self.resources.get(parent)?.children.get(segment).copied(),
            None => self.find_root(segment),
        }
    }

    /// Linear scan of `roots` comparing the stored segment string. `roots` holds one element in
    /// production (the synthetic FS root); the scan is `&str`-vs-`&str` (`CompactString::as_str`),
    /// impl-independent and allocation-free.
    fn find_root(&self, segment: &str) -> Option<ResourceId> {
        self.roots.iter().copied().find(|&id| {
            self.resources.get(id).is_some_and(|resource| resource.segment.as_str() == segment)
        })
    }

    /// `key` claims `id`'s watch with `mask`, in place of what it claimed there before. Returns the
    /// union to ask the sensor for where an ask is owed — the slot held no claim or is unbound, the
    /// union moved, or `key` is a descendant's, whose entry a walk read before its watch, and has
    /// just arrived — and the slot is then bound, until its object leaves its name, the sensor
    /// refuses its watch, or an overflow loses word of it ([`Self::depart`], [`Self::refuse`],
    /// [`Self::reask`]). A stale `id` owes nothing.
    #[must_use]
    pub fn claim(&mut self, id: ResourceId, key: ContribKey, mask: ClassSet) -> Option<ClassSet> {
        let resource = self.resources.get_mut(id)?;
        // The union a bound watch was registered for: none where the slot held no claim or was
        // unbound, its mark going with this claim, which then asks.
        let held = (self.unbound.remove(&id).is_none() && resource.is_claimed())
            .then(|| resource.events_union());
        let arrived = resource.contributions.insert(key, mask).is_none();
        let union = resource.events_union();
        (held != Some(union) || arrived && key.reads_first()).then_some(union)
    }

    /// `key` lets go of `id`'s watch. A key `id` does not hold, or a stale `id`, owes nothing.
    pub fn release(&mut self, id: ResourceId, key: ContribKey) -> Release {
        let Some(resource) = self.resources.get_mut(id) else {
            return Release::Unchanged;
        };
        let held = resource.events_union();
        if resource.contributions.remove(&key).is_none() {
            return Release::Unchanged;
        }
        if !resource.is_claimed() {
            self.unbound.remove(&id);
            return Release::Emptied;
        }
        let union = resource.events_union();
        // An unbound slot is asked again by a claim that arrives, never by a narrowing: a refused
        // watch is not retried, and a departure's own releases would ask at a name holding nothing.
        if union == held || self.unbound.contains_key(&id) {
            Release::Unchanged
        } else {
            Release::Narrowed(union)
        }
    }

    /// The object at `id` left its name: a bound slot is unbound by it. A refused slot stays refused:
    /// its kept watch reporting the old object's departure says nothing of the object the sensor
    /// would not watch.
    pub fn depart(&mut self, id: ResourceId) {
        if self.resources.get(id).is_some_and(Resource::is_claimed) {
            self.unbound.entry(id).or_insert(UnboundReason::Departed);
        }
    }

    /// The sensor refused `id`'s watch: the slot is unbound by it, a departed one included.
    pub fn refuse(&mut self, id: ResourceId) {
        if self.resources.get(id).is_some_and(Resource::is_claimed) {
            self.unbound.insert(id, UnboundReason::Refused);
        }
    }

    /// An overflow lost what `id`'s watch said, its object's departure maybe among it. Returns the
    /// union to ask the sensor for again, by no claim, where a claim on the bound slot reads its
    /// entry after its watch: no read asks for that watch again. A bound slot whose claims all read
    /// first is unbound instead, and the commit that still shows its entry asks again, after its
    /// read. A stale or unbound `id` owes nothing.
    #[must_use]
    pub fn reask(&mut self, id: ResourceId) -> Option<ClassSet> {
        let resource = self
            .resources
            .get(id)
            .filter(|resource| resource.is_claimed() && !self.unbound.contains_key(&id))?;
        if resource.contributions.keys().all(|key| key.reads_first()) {
            self.unbound.insert(id, UnboundReason::Departed);
            return None;
        }
        Some(resource.events_union())
    }

    /// The claimed slots whose object left its name, or an overflow lost word of it
    /// ([`Self::reask`]), and that no ask has bound since.
    pub fn departed(&self) -> impl Iterator<Item = ResourceId> + '_ {
        self.unbound.iter().filter_map(|(&id, &why)| (why == UnboundReason::Departed).then_some(id))
    }

    /// The claimed slots whose watch is not taken to be on the object under their name, whatever
    /// the reason: no watch speaks for what such a slot's entry does.
    pub fn unbound(&self) -> impl Iterator<Item = ResourceId> + '_ {
        self.unbound.keys().copied()
    }

    /// The claimed slots whose watch is taken to be on the object under their name.
    pub fn bound(&self) -> impl Iterator<Item = ResourceId> + '_ {
        self.resources.iter().filter_map(|(id, resource)| {
            (resource.is_claimed() && !self.unbound.contains_key(&id)).then_some(id)
        })
    }

    /// Remove the slot iff [`Resource::has_anchors`] is `false`, then cascade the same check up the
    /// parent chain. Returns `true` iff the **caller's** slot was removed (the cascade past it is
    /// best-effort hygiene); the caller's `ResourceId` becomes stale on a `true` return.
    ///
    /// **Why cascade.** Reaping a slot unlinks it from its parent's `children` map. If the parent
    /// now has no anchors of its own — no remaining children, no profiles, no contributions — it is
    /// also orphaned and should reap. Without the cascade, every release helper that targets a leaf
    /// slot would silently leave its now-orphaned ancestor chain behind, since `try_reap` is a local
    /// op. The cascade is structurally bounded by the tree depth from `id` to its root (filesystem
    /// path depth, single-digit in practice) and gated at every step by `has_anchors`, so it never
    /// tears down a slot still claimed by some live owner.
    ///
    /// **Cascade stop conditions.** The walk halts as soon as it encounters a parent that still has
    /// anchors (the normal case — a sibling child, a co-resident Profile, or another contribution
    /// keeps it alive) or reaches a root (parent = `None`).
    pub fn try_reap(&mut self, id: ResourceId) -> bool {
        let Some(resource) = self.resources.get(id) else {
            return false;
        };
        if resource.has_anchors() {
            return false;
        }

        let mut current = id;
        loop {
            // Invariant: `resources[current]` is live and `has_anchors() == false`. The first
            // iteration enters here from the gate above; subsequent iterations enter after the
            // cascade check below.
            //
            // Take ownership of the slot out of the slotmap. `parent` and `segment` are then read
            // off the owned `Resource` with no clone — the segment string dies *with* the slot, which
            // is exactly why there is no unbounded store of segment strings by construction.
            // `.expect` pins the loop invariant: a panic here would mean a non-live `current` reached
            // the body, which the gate above and the cascade re-test below structurally forbid.
            let removed = self
                .resources
                .remove(current)
                .expect("try_reap loop invariant: `current` names a live slot");

            let Some(parent) = removed.parent else {
                self.roots.retain(|root| *root != current);
                return true;
            };
            // A slot with a child is never reaped, so the parent is live.
            let Some(parent_resource) = self.resources.get_mut(parent) else {
                return true;
            };
            parent_resource.children.remove(removed.segment.as_str());
            if parent_resource.has_anchors() {
                return true;
            }
            current = parent;
        }
    }

    #[must_use]
    pub fn parent(&self, id: ResourceId) -> Option<ResourceId> {
        self.resources.get(id)?.parent
    }

    /// Iterator over strict ancestors (excludes `id` itself). Yields parent, grandparent, ..., until
    /// a root is reached.
    pub fn ancestors(&self, id: ResourceId) -> impl Iterator<Item = ResourceId> + '_ {
        std::iter::successors(self.parent(id), move |&ancestor| self.parent(ancestor))
    }

    /// The Profiles anchored at `id`, in attach order.
    pub fn profiles(&self, id: ResourceId) -> impl Iterator<Item = ProfileId> + '_ {
        self.resources
            .get(id)
            .into_iter()
            .flat_map(|resource| resource.profiles.iter().map(|&(_, profile)| profile))
    }

    /// The Profile anchored at `id` under `config_hash`: a Profile is one per `(resource,
    /// config_hash)`. `None` where the slot holds none under that hash, or is gone.
    #[must_use]
    pub fn find_profile(&self, id: ResourceId, config_hash: u64) -> Option<ProfileId> {
        let (_, profile) =
            self.resources.get(id)?.profiles.iter().find(|(hash, _)| *hash == config_hash)?;
        Some(*profile)
    }

    /// Segment string of `id`, if the slot exists.
    ///
    /// The returned `&str` borrows the slot's owned `segment`, so it is invalidated by any `&mut
    /// self` Tree mutation or a reap of `id` — the borrow checker enforces this, so a
    /// name-then-mutate misuse is a compile error rather than a runtime hazard.
    #[must_use]
    pub fn name(&self, id: ResourceId) -> Option<&str> {
        Some(self.resources.get(id)?.segment.as_str())
    }

    /// The names that lead from `ancestor` down to `id`, `id`'s own last: none where `id` is
    /// `ancestor`, and `None` where `id` lies outside it or is gone.
    #[must_use]
    pub fn names_between(
        &self, ancestor: ResourceId, id: ResourceId,
    ) -> Option<SmallVec<[&str; 8]>> {
        let mut names = SmallVec::new();
        let mut current = id;
        // Each step ascends, so the walk meets `ancestor` or leaves a root within `id`'s depth: the
        // Tree holds no cycle, and a bound here would hide one.
        while current != ancestor {
            let resource = self.resources.get(current)?;
            names.push(resource.segment.as_str());
            current = resource.parent?;
        }
        names.reverse();
        Some(names)
    }

    /// The slot's materialised path (`Arc::clone` of the field set at construction). O(1): a slotmap
    /// get plus a refcount bump — no parent walk, no allocation.
    ///
    /// Stays honestly `Option`: `None` iff `id` is stale. The Resource owns its path, so a stale id
    /// has no Resource and therefore no path — hence `None`. The empty-path-as-`Vanished` wire
    /// sentinel is an engine-boundary concern, not this accessor's.
    #[must_use]
    pub fn path_of(&self, id: ResourceId) -> Option<Arc<Path>> {
        self.resources.get(id).map(|resource| Arc::clone(&resource.path))
    }

    #[must_use]
    pub fn get(&self, id: ResourceId) -> Option<&Resource> {
        self.resources.get(id)
    }

    pub fn get_mut(&mut self, id: ResourceId) -> Option<&mut Resource> {
        self.resources.get_mut(id)
    }

    #[must_use]
    pub fn roots(&self) -> &[ResourceId] {
        &self.roots
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.resources.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.resources.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::{Release, Tree, TreePath};
    use crate::ids::{ProfileId, ResourceId};
    use crate::resource::{ContribKey, ResourceRole};
    use crate::sub::ClassSet;
    use proptest::prelude::*;
    use std::path::{Path, PathBuf};

    #[test]
    fn ensure_root_is_idempotent_on_segment() {
        let mut tree = Tree::new();
        let resource1 = tree.ensure_root("alpha", ResourceRole::User);
        let resource2 = tree.ensure_root("alpha", ResourceRole::DescentScaffold);
        assert_eq!(resource1, resource2);
        assert!(matches!(tree.get(resource1).unwrap().role, ResourceRole::User));
        assert_eq!(tree.roots().len(), 1);
    }

    #[test]
    fn ensure_root_distinct_segments_distinct_ids() {
        let mut tree = Tree::new();
        let resource1 = tree.ensure_root("/alpha", ResourceRole::User);
        let resource2 = tree.ensure_root("/beta", ResourceRole::User);
        assert_ne!(resource1, resource2);
        assert_eq!(tree.roots().len(), 2);
    }

    #[test]
    fn ensure_root_after_reap_mints_fresh_slot() {
        let mut tree = Tree::new();
        let resource1 = tree.ensure_root("gamma", ResourceRole::User);
        assert!(tree.try_reap(resource1));
        let resource2 = tree.ensure_root("gamma", ResourceRole::User);
        assert_ne!(resource1, resource2);
    }

    #[test]
    fn ensure_child_creates_and_is_idempotent() {
        let mut tree = Tree::new();
        let parent = tree.ensure_root("/p", ResourceRole::User);
        let resource1 =
            tree.ensure_child(parent, "child", ResourceRole::User).expect("parent is live");
        let resource2 = tree
            .ensure_child(parent, "child", ResourceRole::DescentScaffold)
            .expect("parent is live");
        assert_eq!(resource1, resource2);
        assert!(matches!(tree.get(resource1).unwrap().role, ResourceRole::User));
    }

    #[test]
    fn ensure_child_returns_none_for_reaped_id() {
        let mut tree = Tree::new();
        let parent = tree.ensure_root("/p", ResourceRole::User);
        assert!(tree.try_reap(parent));
        assert_eq!(tree.ensure_child(parent, "child", ResourceRole::User), None);
    }

    /// The slotmap null key names no slot, as a reaped id names none.
    #[test]
    fn ensure_child_returns_none_for_default_id() {
        let mut tree = Tree::new();
        assert_eq!(tree.ensure_child(ResourceId::default(), "child", ResourceRole::User), None);
    }

    /// A claim asks where no bound watch stands — on a slot no claim held, even for no class, and
    /// on a departed or a refused one — and its ask binds the slot.
    #[test]
    fn a_claim_asks_where_no_bound_watch_stands() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("resource", ResourceRole::User);
        let profile = ProfileId::default();
        let (anchor, parent) = (ContribKey::Anchor(profile), ContribKey::WatchRootParent(profile));
        let none = ClassSet::EMPTY;
        assert_eq!(tree.claim(resource, anchor, none), Some(none), "a slot no claim held");
        assert_eq!(tree.claim(resource, parent, none), None, "a bound watch, its union standing");
        tree.depart(resource);
        assert_eq!(tree.claim(resource, parent, none), Some(none), "a departed slot");
        assert_eq!(tree.claim(resource, parent, none), None, "bound by the ask");
        tree.refuse(resource);
        assert_eq!(tree.claim(resource, parent, none), Some(none), "a refused slot");
    }

    /// A claim asks where the union moves, its own mask replaced in it.
    #[test]
    fn a_claim_asks_where_the_union_moves() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("resource", ResourceRole::User);
        let profile = ProfileId::default();
        let (anchor, parent) = (ContribKey::Anchor(profile), ContribKey::WatchRootParent(profile));
        let _ = tree.claim(resource, anchor, ClassSet::CONTENT);
        assert_eq!(
            tree.claim(resource, parent, ClassSet::STRUCTURE),
            Some(ClassSet::CONTENT | ClassSet::STRUCTURE)
        );
        assert_eq!(tree.claim(resource, parent, ClassSet::CONTENT), Some(ClassSet::CONTENT));
    }

    /// A claim whose entry is read before its watch asks when it arrives, whatever stands; the same
    /// claim again does not.
    #[test]
    fn a_claim_that_reads_first_asks_when_it_arrives() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("resource", ResourceRole::User);
        let profile = ProfileId::default();
        let _ = tree.claim(resource, ContribKey::Anchor(profile), ClassSet::CONTENT);
        let descendant = ContribKey::Descendant(profile);
        assert_eq!(tree.claim(resource, descendant, ClassSet::CONTENT), Some(ClassSet::CONTENT));
        assert_eq!(tree.claim(resource, descendant, ClassSet::CONTENT), None);
    }

    /// A release narrows the union only on a bound slot, and owes nothing where the union stands or
    /// the key held no claim.
    #[test]
    fn a_release_narrows_only_a_bound_slot() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("resource", ResourceRole::User);
        let profile = ProfileId::default();
        let (anchor, parent, descent) = (
            ContribKey::Anchor(profile),
            ContribKey::WatchRootParent(profile),
            ContribKey::DescentPrefix(profile),
        );
        let _ = tree.claim(resource, anchor, ClassSet::CONTENT);
        let _ = tree.claim(resource, parent, ClassSet::STRUCTURE);
        let _ = tree.claim(resource, descent, ClassSet::STRUCTURE);
        assert_eq!(tree.release(resource, descent), Release::Unchanged, "the union stands");
        assert_eq!(tree.release(resource, descent), Release::Unchanged, "a claim not held");
        assert_eq!(tree.release(resource, parent), Release::Narrowed(ClassSet::CONTENT));
        let _ = tree.claim(resource, parent, ClassSet::STRUCTURE);
        tree.depart(resource);
        assert_eq!(tree.release(resource, parent), Release::Unchanged, "an unbound slot");
    }

    /// The last claim's release lets the watch go whatever the slot's mark: the sensor keeps a
    /// departed object's watch until then.
    #[test]
    fn the_last_release_lets_the_watch_go_whatever_the_mark() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("resource", ResourceRole::User);
        let key = ContribKey::Anchor(ProfileId::default());
        let _ = tree.claim(resource, key, ClassSet::CONTENT);
        assert_eq!(tree.release(resource, key), Release::Emptied, "a bound slot");
        let _ = tree.claim(resource, key, ClassSet::CONTENT);
        tree.depart(resource);
        assert_eq!(tree.release(resource, key), Release::Emptied, "a departed slot");
    }

    /// A claimed slot is departed from its departure to the ask that binds it, or the release that
    /// leaves it unclaimed; a slot no claim holds never is.
    #[test]
    fn a_slot_is_departed_until_an_ask_or_its_last_release() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("resource", ResourceRole::User);
        let key = ContribKey::Descendant(ProfileId::default());
        let departed = |tree: &Tree| tree.departed().collect::<Vec<_>>();
        tree.depart(resource);
        assert_eq!(departed(&tree), [], "a slot no claim holds");
        let _ = tree.claim(resource, key, ClassSet::CONTENT);
        tree.depart(resource);
        assert_eq!(departed(&tree), [resource]);
        let _ = tree.claim(resource, key, ClassSet::CONTENT);
        assert_eq!(departed(&tree), [], "an ask binds it");
        tree.depart(resource);
        let _ = tree.release(resource, key);
        assert_eq!(departed(&tree), [], "the last release");
    }

    /// A claimed slot is bound until its object departs or its watch is refused, and again once a
    /// claim's ask binds it; a slot no claim holds never is.
    #[test]
    fn a_claimed_slot_is_bound_until_a_departure_or_a_refusal() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("resource", ResourceRole::User);
        let key = ContribKey::Descendant(ProfileId::default());
        let bound = |tree: &Tree| tree.bound().collect::<Vec<_>>();
        assert_eq!(bound(&tree), [], "a slot no claim holds");
        let _ = tree.claim(resource, key, ClassSet::CONTENT);
        assert_eq!(bound(&tree), [resource]);
        tree.depart(resource);
        assert_eq!(bound(&tree), [], "departed");
        let _ = tree.claim(resource, key, ClassSet::CONTENT);
        assert_eq!(bound(&tree), [resource], "an ask binds it");
        tree.refuse(resource);
        assert_eq!(bound(&tree), [], "refused");
    }

    /// An overflow asks again at once for a bound slot a claim reading its entry after its watch
    /// holds, and unbinds one whose claims all read first, which the commit that shows it asks again;
    /// an unbound slot owes nothing.
    #[test]
    fn an_overflow_asks_now_where_no_read_would_and_unbinds_the_rest() {
        let mut tree = Tree::new();
        let [anchored, viewed] = ["a", "v"].map(|name| tree.ensure_root(name, ResourceRole::User));
        let profile = ProfileId::default();
        let view = ContribKey::Descendant(profile);
        let _ = tree.claim(anchored, ContribKey::Anchor(profile), ClassSet::CONTENT);
        let _ = tree.claim(anchored, view, ClassSet::STRUCTURE);
        let _ = tree.claim(viewed, view, ClassSet::CONTENT);
        assert_eq!(tree.reask(anchored), Some(ClassSet::CONTENT | ClassSet::STRUCTURE));
        assert_eq!(tree.reask(viewed), None);
        assert_eq!(tree.departed().collect::<Vec<_>>(), [viewed], "left to its commit");
        assert_eq!(
            tree.bound().collect::<Vec<_>>(),
            [anchored],
            "an ask by no claim binds nothing"
        );
        tree.refuse(anchored);
        assert_eq!(tree.reask(anchored), None, "an unbound slot owes nothing");
    }

    /// A refusal overwrites a departure, and a departure no refusal: the refused slot's kept watch
    /// reporting its old object gone says nothing of the object the sensor would not watch.
    #[test]
    fn a_refusal_overwrites_a_departure_and_a_departure_no_refusal() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("resource", ResourceRole::User);
        let _ =
            tree.claim(resource, ContribKey::Descendant(ProfileId::default()), ClassSet::CONTENT);
        tree.depart(resource);
        assert_eq!(tree.departed().count(), 1);
        tree.refuse(resource);
        assert_eq!(tree.departed().count(), 0, "refused over departed");
        tree.depart(resource);
        assert_eq!(tree.departed().count(), 0, "still refused");
    }

    #[test]
    fn a_stale_slot_owes_nothing() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("resource", ResourceRole::User);
        assert!(tree.try_reap(resource));
        let key = ContribKey::Anchor(ProfileId::default());
        tree.depart(resource);
        tree.refuse(resource);
        assert_eq!(tree.reask(resource), None);
        assert_eq!(tree.claim(resource, key, ClassSet::CONTENT), None);
        assert_eq!(tree.release(resource, key), Release::Unchanged);
    }

    fn any_role() -> impl Strategy<Value = ResourceRole> {
        prop_oneof![
            Just(ResourceRole::User),
            Just(ResourceRole::WatchRootParent),
            Just(ResourceRole::DescentScaffold),
        ]
    }

    fn any_segment() -> impl Strategy<Value = String> {
        "[a-zA-Z][a-zA-Z0-9_.-]{0,8}".prop_map(String::from)
    }

    proptest! {
        #[test]
        fn prop_ensure_idempotent(
            segment in any_segment(),
            role_a in any_role(),
            role_b in any_role(),
        ) {
            let mut tree = Tree::new();
            let resource1 = tree.ensure_root(&segment, role_a);
            let resource2 = tree.ensure_root(&segment, role_b);
            prop_assert_eq!(resource1, resource2);
            prop_assert_eq!(tree.len(), 1);
        }

        #[test]
        fn prop_find_round_trip(segment in any_segment()) {
            let mut tree = Tree::new();
            prop_assert!(tree.find(None, &segment).is_none());
            let id = tree.ensure_root(&segment, ResourceRole::User);
            prop_assert_eq!(tree.find(None, &segment), Some(id));
        }

        #[test]
        fn prop_reap_invalidates(segment in any_segment()) {
            let mut tree = Tree::new();
            let id = tree.ensure_root(&segment, ResourceRole::User);
            prop_assert!(tree.try_reap(id));
            prop_assert!(tree.get(id).is_none());
            prop_assert!(tree.find(None, &segment).is_none());
            prop_assert!(tree.is_empty());
        }

        #[test]
        fn prop_rename_invalidates_id(
            old_segment in any_segment(),
            new_segment in any_segment(),
        ) {
            prop_assume!(old_segment != new_segment);
            prop_assume!(old_segment != "sibling" && new_segment != "sibling");
            let mut tree = Tree::new();
            let parent = tree.ensure_root("p", ResourceRole::User);
            let _sibling = tree.ensure_child(parent, "sibling", ResourceRole::User).expect("test live parent");
            let old_resource = tree
                .ensure_child(parent, &old_segment, ResourceRole::User)
                .expect("test live parent");
            prop_assert!(tree.try_reap(old_resource));
            let new_resource = tree
                .ensure_child(parent, &new_segment, ResourceRole::User)
                .expect("test live parent");
            prop_assert_ne!(old_resource, new_resource);
        }

        #[test]
        fn prop_path_of_inverse_of_walk(
            segments in proptest::collection::vec(any_segment(), 1..6),
        ) {
            let mut tree = Tree::new();
            let mut parent: Option<ResourceId> = None;
            let mut last = None;
            for segment in &segments {
                let id = match parent {
                    None => tree.ensure_root(segment, ResourceRole::User),
                    Some(parent) => tree
                        .ensure_child(parent, segment, ResourceRole::User)
                        .expect("test live parent"),
                };
                parent = Some(id);
                last = Some(id);
            }
            let id = last.unwrap();
            let mut expected = PathBuf::new();
            for segment in &segments {
                expected.push(segment);
            }
            let actual = tree.path_of(id);
            prop_assert_eq!(actual.as_deref(), Some(expected.as_path()));
        }

        /// Forward regression guard for the segment-store growth class. Populate N distinct-segment
        /// children under a parent kept alive by a contribution (so the reap cascade cannot take
        /// the parent out from under the assertion), then reap each child. Every child slot and every
        /// children-map entry must return to the pre-population baseline. Together with the
        /// structural guarantee — the Tree holds no second segment store, a compile-time fact — this
        /// pins the unbounded-growth class shut: segment strings die with their slots by
        /// construction, with no reclaim API required.
        #[test]
        fn prop_reap_releases_segment(
            raw in proptest::collection::vec(any_segment(), 1..16),
        ) {
            // `ensure_child` is idempotent on segment; dedup so the population count is exactly the
            // distinct-segment count.
            let mut segments: Vec<String> = raw;
            segments.sort();
            segments.dedup();

            let mut tree = Tree::new();
            let parent = tree.ensure_root("anchor-root", ResourceRole::User);
            let _ = tree.claim(
                parent,
                ContribKey::Anchor(ProfileId::default()),
                ClassSet::STRUCTURE,
            );
            let base_len = tree.len(); // parent only

            for segment in &segments {
                tree.ensure_child(parent, segment, ResourceRole::User)
                    .expect("parent is anchored, never stale");
            }
            prop_assert_eq!(tree.len(), base_len + segments.len());
            prop_assert_eq!(tree.get(parent).unwrap().children().len(), segments.len());

            for segment in &segments {
                let id = tree.find(Some(parent), segment).expect("just created");
                prop_assert!(tree.try_reap(id));
            }

            // Every child slot released; the parent retained only by its contribution; the children
            // map fully drained.
            prop_assert_eq!(tree.len(), base_len);
            prop_assert!(tree.get(parent).unwrap().children().is_empty());
        }
    }

    /// Role is metadata, not retention: a `WatchRootParent` slot with no structural anchors
    /// (children, profiles, contributions) is reapable. Were the role tag alone to pin the slot,
    /// every Profile reap would leak its watch-root parent slot. See `has_anchors`'s rustdoc for
    /// the contract.
    #[test]
    fn try_reap_succeeds_for_role_only_slot() {
        let mut tree = Tree::new();
        let id = tree.ensure_root("watch-root", ResourceRole::WatchRootParent);
        assert!(tree.try_reap(id), "role is metadata; a slot with no structural anchors reaps");
        assert!(tree.get(id).is_none());
    }

    #[test]
    fn try_reap_refused_with_children() {
        let mut tree = Tree::new();
        let parent = tree.ensure_root("parent", ResourceRole::User);
        let _child =
            tree.ensure_child(parent, "child", ResourceRole::User).expect("test live parent");
        assert!(!tree.try_reap(parent), "parent with child must not reap");
        assert!(tree.get(parent).is_some());
    }

    /// Reaping a leaf unlinks it from its parent's `children`, which may orphan the parent. The
    /// cascade walks up and reaps each ancestor that no longer has any anchors, stopping at the first
    /// ancestor that still does. With `ensure_path`'s `DescentScaffold` intermediates anchored only
    /// by the chain to a now-reaped leaf, the cascade frees the whole prefix on a single `try_reap`
    /// of the leaf.
    #[test]
    fn try_reap_cascades_through_role_only_ancestors() {
        let mut tree = Tree::new();
        let leaf = tree.ensure_path(&tree_path("/a/b"), ResourceRole::User);
        let root = tree.find(None, "/").unwrap();
        let a = tree.find(Some(root), "a").unwrap();
        assert!(matches!(tree.get(root).unwrap().role, ResourceRole::DescentScaffold));
        assert!(matches!(tree.get(a).unwrap().role, ResourceRole::DescentScaffold));

        assert!(tree.try_reap(leaf), "leaf reaps on the empty edge");

        assert!(tree.get(leaf).is_none());
        assert!(tree.get(a).is_none(), "a cascaded — only the leaf held it");
        assert!(tree.get(root).is_none(), "the root cascaded — only a held it");
        assert!(tree.is_empty());
    }

    /// The cascade stops at the first ancestor that still has any anchor — here, a sibling subtree.
    /// The intermediate ancestor shared by the reaped leaf and the surviving sibling stays alive.
    #[test]
    fn try_reap_cascade_halts_at_anchored_ancestor() {
        let mut tree = Tree::new();
        let root = tree.ensure_root("root", ResourceRole::User);
        let mid = tree
            .ensure_child(root, "mid", ResourceRole::DescentScaffold)
            .expect("test live parent");
        let a = tree.ensure_child(mid, "a", ResourceRole::User).expect("test live parent");
        let _b = tree.ensure_child(mid, "b", ResourceRole::User).expect("test live parent");

        assert!(tree.try_reap(a), "a reaps — no anchors of its own");

        assert!(tree.get(a).is_none());
        assert!(tree.get(mid).is_some(), "mid still has sibling `b` as a child — cascade halts");
        assert!(tree.get(root).is_some());
    }

    /// Multi-claimant retention: a slot anchored only by a co-resident contribution survives the
    /// reap of one claim. The cascade does not fire because the slot itself never becomes empty.
    #[test]
    fn try_reap_refused_with_live_contribution() {
        let mut tree = Tree::new();
        let id = tree.ensure_root("root", ResourceRole::User);
        let _ = tree.claim(id, ContribKey::Anchor(ProfileId::default()), ClassSet::STRUCTURE);
        assert!(!tree.try_reap(id), "live contribution is itself a retention anchor");
        assert!(tree.get(id).is_some());
    }

    #[test]
    fn ancestors_walks_to_root() {
        let mut tree = Tree::new();
        let resource0 = tree.ensure_root("root", ResourceRole::User);
        let resource1 =
            tree.ensure_child(resource0, "a", ResourceRole::User).expect("test live parent");
        let resource2 =
            tree.ensure_child(resource1, "b", ResourceRole::User).expect("test live parent");
        let resource3 =
            tree.ensure_child(resource2, "c", ResourceRole::User).expect("test live parent");

        let chain: Vec<_> = tree.ancestors(resource3).collect();
        assert_eq!(chain, vec![resource2, resource1, resource0]);
    }

    #[test]
    fn names_between_lead_down_from_the_ancestor() {
        let mut tree = Tree::new();
        let d = tree.ensure_path(&tree_path("/a/b/c/d"), ResourceRole::User);
        let a = tree.ensure_path(&tree_path("/a"), ResourceRole::User);
        assert_eq!(tree.names_between(a, d).as_deref(), Some(&["b", "c", "d"][..]));
        assert_eq!(tree.names_between(d, d).as_deref(), Some(&[][..]));
    }

    #[test]
    fn names_between_miss_a_slot_outside_the_ancestor_or_gone() {
        let mut tree = Tree::new();
        let b = tree.ensure_path(&tree_path("/a/b"), ResourceRole::User);
        let c = tree.ensure_path(&tree_path("/a/c"), ResourceRole::User);
        let a = tree.parent(b).expect("b lies under a");
        assert_eq!(tree.names_between(a, b).as_deref(), Some(&["b"][..]));
        assert!(tree.names_between(b, a).is_none(), "a lies above b: its walk up leaves a root");
        assert_eq!(tree.names_between(a, c).as_deref(), Some(&["c"][..]));
        assert!(tree.try_reap(c));
        assert!(tree.names_between(a, c).is_none(), "c is gone");
    }

    #[test]
    fn path_of_handles_absolute_root_segment() {
        let mut tree = Tree::new();
        let root = tree.ensure_root("/home", ResourceRole::User);
        let user = tree.ensure_child(root, "user", ResourceRole::User).expect("test live parent");
        let project =
            tree.ensure_child(user, "project", ResourceRole::User).expect("test live parent");

        assert_eq!(tree.path_of(project).as_deref(), Some(Path::new("/home/user/project")));
    }

    #[test]
    fn path_of_returns_none_for_stale_id() {
        let mut tree = Tree::new();
        let id = tree.ensure_root("x", ResourceRole::User);
        assert!(tree.try_reap(id));
        assert!(tree.path_of(id).is_none());
    }

    #[test]
    fn distinct_roots_are_independent() {
        let mut tree = Tree::new();
        let resource1 = tree.ensure_root("/a", ResourceRole::User);
        let resource2 = tree.ensure_root("/b", ResourceRole::User);
        assert_ne!(resource1, resource2);
        assert_eq!(tree.roots().len(), 2);
    }

    fn tree_path(path: &str) -> TreePath {
        Tree::parse_attach_path(Path::new(path)).expect("an absolute path")
    }

    #[test]
    fn ensure_path_creates_intermediate_scaffolds() {
        let mut tree = Tree::new();
        let leaf = tree.ensure_path(&tree_path("/a/b"), ResourceRole::User);

        assert_eq!(tree.name(leaf), Some("b"));
        let a = tree.parent(leaf).unwrap();
        let root = tree.parent(a).unwrap();
        assert!(tree.parent(root).is_none(), "the FS-root is a root");

        assert!(matches!(tree.get(root).unwrap().role, ResourceRole::DescentScaffold));
        assert!(matches!(tree.get(a).unwrap().role, ResourceRole::DescentScaffold));
        assert!(matches!(tree.get(leaf).unwrap().role, ResourceRole::User));
    }

    #[test]
    fn ensure_path_preserves_existing_user_role() {
        let mut tree = Tree::new();
        let root = tree.ensure_root("/", ResourceRole::User);
        let leaf = tree.ensure_path(&tree_path("/b"), ResourceRole::User);
        assert!(matches!(tree.get(root).unwrap().role, ResourceRole::User));
        assert!(matches!(tree.get(leaf).unwrap().role, ResourceRole::User));
    }

    #[test]
    fn ensure_path_of_the_root_alone_takes_the_leaf_role() {
        let mut tree = Tree::new();
        let id = tree.ensure_path(&tree_path("/"), ResourceRole::User);
        assert!(matches!(tree.get(id).unwrap().role, ResourceRole::User));
    }

    #[test]
    fn promote_scaffold_flips_descent_scaffold_to_new_role() {
        // The materialization path: a descent-walk scaffold acquires a real purpose and its tag flips
        // for diagnostic clarity.
        let mut tree = Tree::new();
        let id = tree.ensure_root("x", ResourceRole::DescentScaffold);
        tree.promote_scaffold(id, ResourceRole::User);
        assert!(matches!(tree.get(id).unwrap().role, ResourceRole::User));
    }

    /// Anchor materialization relies on this strictly-safer property: a slot a co-resident peer
    /// already promoted to a real role (`User` or `WatchRootParent`) is never clobbered back by a
    /// later promotion. Pinning it keeps the conditional-promote contract regression-protected.
    #[test]
    fn promote_scaffold_is_noop_on_an_already_real_role() {
        let mut tree = Tree::new();

        let user = tree.ensure_root("u", ResourceRole::User);
        tree.promote_scaffold(user, ResourceRole::WatchRootParent);
        assert!(
            matches!(tree.get(user).unwrap().role, ResourceRole::User),
            "User is a real role; promote_scaffold must not overwrite it",
        );

        let parent = tree.ensure_root("p", ResourceRole::WatchRootParent);
        tree.promote_scaffold(parent, ResourceRole::User);
        assert!(
            matches!(tree.get(parent).unwrap().role, ResourceRole::WatchRootParent),
            "WatchRootParent is a real role; a peer's claim survives",
        );
    }

    #[test]
    fn promote_scaffold_on_stale_id_is_noop() {
        let mut tree = Tree::new();
        let id = tree.ensure_root("x", ResourceRole::DescentScaffold);
        assert!(tree.try_reap(id));
        tree.promote_scaffold(id, ResourceRole::User);
        // No panic; the reaped slot stays gone.
        assert!(tree.get(id).is_none());
    }

    mod parse_attach_path {
        use super::super::{AttachPathError, Tree};
        use std::path::Path;

        #[test]
        fn deep_path_preserves_each_segment() {
            let path =
                Tree::parse_attach_path(Path::new("/var/log/myapp")).expect("absolute parses");
            assert_eq!(path.segments(), ["var", "log", "myapp"]);
        }

        #[test]
        fn root_only_path_holds_no_segment() {
            let path = Tree::parse_attach_path(Path::new("/")).expect("root-only parses");
            assert_eq!(path.segments(), [] as [&str; 0]);
        }

        #[test]
        fn empty_is_non_absolute() {
            assert_eq!(Tree::parse_attach_path(Path::new("")), Err(AttachPathError::NonAbsolute));
        }

        #[test]
        fn relative_is_non_absolute() {
            assert_eq!(
                Tree::parse_attach_path(Path::new("foo")),
                Err(AttachPathError::NonAbsolute),
            );
            assert_eq!(
                Tree::parse_attach_path(Path::new("foo/bar")),
                Err(AttachPathError::NonAbsolute),
            );
        }

        #[test]
        fn parent_dir_rejected() {
            assert_eq!(
                Tree::parse_attach_path(Path::new("/var/../log")),
                Err(AttachPathError::NonCanonical),
            );
        }

        #[test]
        fn non_utf8_rejected() {
            use std::ffi::OsStr;
            use std::os::unix::ffi::OsStrExt;
            use std::path::PathBuf;

            let bad_segment = OsStr::from_bytes(&[0xFF, 0xFE]);
            let mut path = PathBuf::from("/foo");
            path.push(bad_segment);
            path.push("bar");

            assert_eq!(Tree::parse_attach_path(&path), Err(AttachPathError::NonUtf8));
        }

        #[test]
        fn each_hint_names_its_condition() {
            assert!(
                AttachPathError::NonAbsolute.hint().contains("absolute"),
                "NonAbsolute hint must include 'absolute'",
            );
            assert!(
                AttachPathError::NonUtf8.hint().contains("non-UTF-8"),
                "NonUtf8 hint must include 'non-UTF-8'",
            );
            assert!(
                AttachPathError::EmptyComponent.hint().contains("empty"),
                "EmptyComponent hint must include 'empty'",
            );
            assert!(
                AttachPathError::NonCanonical.hint().contains("non-canonical"),
                "NonCanonical hint must include 'non-canonical'",
            );
            assert!(
                AttachPathError::WindowsPrefix.hint().contains("Windows"),
                "WindowsPrefix hint must include 'Windows'",
            );
        }
    }
}
