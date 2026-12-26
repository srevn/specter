//! `Tree` — the slots of watched paths, the claims on each slot's watch, and what the kernel last
//! said of that watch.
//!
//! `Tree` is a **single-arena** structure: a generational `SlotMap` of `Resource`s, every one under
//! the slot of `/`. Each `Resource` owns its `segment` string outright, so there is no second store
//! to keep in lockstep with the slotmap — a slot's identity and its name live and die together, and
//! the only growth class is bounded by the live-slot count.
//!
//! Identity model: `(parent, segment)` is the slot. The same `(parent, segment)` always returns the
//! same `ResourceId`. Recreation at a slot something still holds reuses the id; a reaped slot mints
//! a fresh id on the next `ensure_child`.
//!
//! Its API is `&str`-keyed; segment lookups are allocation-free (`CompactString: Borrow<str>`), and
//! a segment string is materialised only when a slot is actually created.

mod resource;

pub(crate) use resource::{ClaimKey, Resource};

use compact_str::CompactString;
use slotmap::SlotMap;
use smallvec::SmallVec;
use specter_core::{
    AttachPath, ClassSet, EntryPath, ResourceId, ResourceKind, WatchFailure, WatchId,
};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// The root's name, and its path: each slot's path below it is its parent's with its segment pushed,
/// so every slot's path is absolute ([`Tree::path_of`]).
const FS_ROOT_SEGMENT: &str = "/";

/// Why a slot's watch is not taken to be on the object under its name: what the kernel last said of
/// it.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum UnboundReason {
    /// The watched object left its name — a departure note, an ask that found nothing there, a look
    /// that found a held anchor's path stopped short of it — or word of it is in doubt
    /// ([`Tree::reask`]): the commit that still shows the entry asks again. It is said of the watch
    /// the slot's claims lean on, and goes with the last of them.
    Departed,
    /// The sensor could not put the watch on the name's object, as its failure says: no commit asks
    /// again, and a claim that arrives does. It is the slot's last answer, whoever asked, and stands
    /// past the slot's claims, and past a waiting watch's look that finds the name empty: the next
    /// ask's refusal is news against it ([`Tree::refuse`]).
    Refused(WatchFailure),
}

#[derive(Debug, Default)]
pub(crate) struct Tree {
    resources: SlotMap<ResourceId, Resource>,
    /// The slot of `/`, every other slot's ancestor: `None` until a walk first makes it, which then
    /// stands ([`Self::try_reap`]).
    root: Option<ResourceId>,
    /// The slots held unbound, by what the kernel last said of each. Only its word moves a mark —
    /// an answer, a note, the look that finds a held anchor gone ([`Self::bind`], [`Self::depart`],
    /// [`Self::refuse`]) — or that word in doubt ([`Self::reask`]): a claim asks, and leaves the
    /// mark to its answer. A claimed slot absent from it is taken for bound, from its first claim
    /// on. A departed slot holds a claim; a refused one may hold none, and its mark goes with the
    /// slot.
    unbound: BTreeMap<ResourceId, UnboundReason>,
}

impl Tree {
    /// Walk `path` down from the slot of `/`, ensuring each segment, and return its leaf's slot.
    pub(crate) fn ensure_path(&mut self, path: &AttachPath) -> ResourceId {
        let mut current = self.ensure_root();
        for segment in path.segments() {
            current = self.ensure_child(current, segment).expect("a slot this walk ensured");
        }
        current
    }

    /// The slot of `relative`, a path under `base`'s: `base` itself at the base's own entry, of which
    /// nothing is read. `None` where the Tree holds no slot for a segment on the way.
    #[must_use]
    pub(crate) fn find_descendant(
        &self, base: ResourceId, relative: &EntryPath,
    ) -> Option<ResourceId> {
        let mut current = base;
        for segment in relative.segments() {
            current = self.find(current, segment)?;
        }
        Some(current)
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

    /// The slot of `/`, made where the Tree holds none.
    pub(crate) fn ensure_root(&mut self) -> ResourceId {
        *self.root.get_or_insert_with(|| {
            let segment = CompactString::const_new(FS_ROOT_SEGMENT);
            let path = Arc::from(Path::new(FS_ROOT_SEGMENT));
            self.resources.insert(Resource::new(None, segment, path))
        })
    }

    /// Get-or-create a Resource at `(parent, segment)`. Idempotent. `None` iff `parent` doesn't name
    /// a live slot (reaped, never-existed, or the slotmap null key `ResourceId::default()`).
    ///
    /// Production callers `.expect()` the answer with a panic message pinning whichever structural
    /// invariant keeps `parent` alive. The stale-parent check and the idempotent existing-child hit
    /// both run before any segment string is materialised, so a faulted or idempotent call neither
    /// allocates nor mutates the Tree.
    #[must_use]
    pub(crate) fn ensure_child(&mut self, parent: ResourceId, segment: &str) -> Option<ResourceId> {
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
        let id = self.resources.insert(Resource::new(Some(parent), key.clone(), path));
        self.resources[parent].children.insert(key, id);
        Some(id)
    }

    /// Look up a Resource at `(parent, segment)`. Returns `None` when no slot exists there — never
    /// created, or created and since reaped. The lookup is allocation-free: `segment: &str` keys
    /// the `BTreeMap<CompactString, _>` directly via `CompactString: Borrow<str>`.
    #[must_use]
    pub(crate) fn find(&self, parent: ResourceId, segment: &str) -> Option<ResourceId> {
        self.resources.get(parent)?.children.get(segment).copied()
    }

    /// `key` claims `id`'s watch with `mask`, in place of what it claimed there before. Returns
    /// whether the sensor is owed a word of the slot: it held no claim or is unbound, the union
    /// moved, or `key` has just arrived and its holder reads the slot's entry ([`ClaimKey::reads`]).
    /// An unbound slot stays so until the answer moves its mark. A stale `id` owes nothing.
    #[must_use]
    pub(crate) fn claim(&mut self, id: ResourceId, key: ClaimKey, mask: ClassSet) -> bool {
        let bound = self.is_bound(id);
        let Some(resource) = self.resources.get_mut(id) else {
            return false;
        };
        // The union a bound watch was registered for: none where the slot held no claim or is
        // unbound, which this claim then asks for.
        let held = bound.then(|| resource.events_union());
        let arrived = resource.claims.insert(key, mask).is_none();
        // Another claim's watch may be on an object the name no longer holds, its departure still
        // to be told, and only a bind compares the two: a claim whose holder reads the entry asks
        // for itself, so the read follows a watch on the object the name holds.
        held != Some(resource.events_union()) || arrived && key.reads()
    }

    /// `key` lets go of `id`'s watch. Returns whether the sensor is owed a word of the slot: no claim
    /// is left, and the watch goes, whatever object it is on; or the union narrowed on a bound slot,
    /// and the watch is asked for with it. A key `id` does not hold, or a stale `id`, owes nothing.
    #[must_use]
    pub(crate) fn release(&mut self, id: ResourceId, key: ClaimKey) -> bool {
        let Some(resource) = self.resources.get_mut(id) else {
            return false;
        };
        let held = resource.events_union();
        if resource.claims.remove(&key).is_none() {
            return false;
        }
        if !resource.is_claimed() {
            // A departure was said of the watch this lets go; a refusal, the slot's last answer,
            // stands.
            if self.unbound.get(&id) == Some(&UnboundReason::Departed) {
                self.unbound.remove(&id);
            }
            return true;
        }
        // An unbound slot is asked again by a claim that arrives, never by a narrowing: a refused
        // watch is not retried, and a departure's own releases would ask at a name holding nothing.
        resource.events_union() != held && !self.unbound.contains_key(&id)
    }

    /// An answer put `id`'s watch on the object under its name, of `kind`: the slot is bound, and
    /// holds that kind until an answer binds it again. No-op for a stale `id`.
    pub(crate) fn bind(&mut self, id: ResourceId, kind: ResourceKind) {
        if let Some(resource) = self.resources.get_mut(id) {
            resource.kind = Some(kind);
            self.unbound.remove(&id);
        }
    }

    /// The object at `id` left its name, or nothing is there, as a note, a look or an answer says:
    /// a claimed slot is departed, a refused one included, whose refusal was of what the name held.
    /// Returns whether that is news to the slot: `false` where its last word was a departure, and
    /// for a slot no claim holds or a stale `id`.
    pub(crate) fn depart(&mut self, id: ResourceId) -> bool {
        self.resources.get(id).is_some_and(Resource::is_claimed)
            && self.unbound.insert(id, UnboundReason::Departed) != Some(UnboundReason::Departed)
    }

    /// The sensor refused `id`'s watch, as `failure` says: a claimed slot is refused, a departed
    /// one included. Returns whether that is news to the slot: `false` where its last word was this
    /// refusal, and for a slot no claim holds or a stale `id`.
    #[must_use]
    pub(crate) fn refuse(&mut self, id: ResourceId, failure: WatchFailure) -> bool {
        let refused = UnboundReason::Refused(failure);
        self.resources.get(id).is_some_and(Resource::is_claimed)
            && self.unbound.insert(id, refused) != Some(refused)
    }

    /// What `id`'s watch said is in doubt, its object's departure maybe among it: an overflow lost
    /// some of it, or a watch that holds its anchor there, or stands there, is in doubt that it still
    /// does. Returns whether the sensor is owed a word of the slot again, by no claim: where a claim
    /// there reads its entry after its watch, no read asks for that watch again, on a slot unbound
    /// as on a bound one. A slot whose claims all read first is left to the commit that still shows
    /// its entry, which asks after its read: a bound one is unbound for it, and a refusal stands. A
    /// stale `id`, or a slot no claim holds, owes nothing.
    #[must_use]
    pub(crate) fn reask(&mut self, id: ResourceId) -> bool {
        let Some(resource) = self.resources.get(id).filter(|resource| resource.is_claimed()) else {
            return false;
        };
        if resource.claims.keys().all(|key| key.reads_first()) {
            self.unbound.entry(id).or_insert(UnboundReason::Departed);
            return false;
        }
        true
    }

    /// What the sensor refused `id`'s last ask with; `None` where the slot is not held refused.
    #[must_use]
    pub(crate) fn refusal(&self, id: ResourceId) -> Option<WatchFailure> {
        match *self.unbound.get(&id)? {
            UnboundReason::Refused(failure) => Some(failure),
            UnboundReason::Departed => None,
        }
    }

    /// The claimed slots whose object left its name, or an overflow lost word of it
    /// ([`Self::reask`]), and that no answer has bound or refused since.
    pub(crate) fn departed(&self) -> impl Iterator<Item = ResourceId> + '_ {
        self.unbound.iter().filter_map(|(&id, &why)| (why == UnboundReason::Departed).then_some(id))
    }

    /// The slots whose watch is not taken to be on the object under their name, whatever the reason:
    /// no watch speaks for what such a slot's entry does. A refused one may hold no claim.
    pub(crate) fn unbound(&self) -> impl Iterator<Item = ResourceId> + '_ {
        self.unbound.keys().copied()
    }

    /// Whether `id` is a claimed slot whose watch is taken to be on the object under its name: its
    /// last word was no departure and no refusal.
    #[must_use]
    pub(crate) fn is_bound(&self, id: ResourceId) -> bool {
        self.resources.get(id).is_some_and(Resource::is_claimed) && !self.unbound.contains_key(&id)
    }

    /// The slots that are bound ([`Self::is_bound`]).
    pub(crate) fn bound(&self) -> impl Iterator<Item = ResourceId> + '_ {
        self.resources.keys().filter(|&id| self.is_bound(id))
    }

    /// Remove the slot where nothing holds it ([`Resource::is_held`]), then each ancestor its removal
    /// leaves held by nothing. The slot of `/` stands, held or not. Returns whether the caller's
    /// slot went, its id then stale.
    pub(crate) fn try_reap(&mut self, id: ResourceId) -> bool {
        let mut current = id;
        // One gate, for the caller's slot and for each ancestor. Its last clause is the root's: a
        // slot is reaped off its parent, and `/` has none, so no step makes it again under another
        // number and asks its watch there before the first number's let-go.
        while let Some(resource) = self.resources.get(current)
            && !resource.is_held()
            && let Some(parent) = resource.parent
        {
            let removed = self.resources.remove(current).expect("the gate read it live");
            // A refusal may stand on it still; a departure went with its last claim.
            self.unbound.remove(&current);
            self.resources
                .get_mut(parent)
                .expect("a slot with a child is never reaped")
                .children
                .remove(removed.segment.as_str());
            current = parent;
        }
        current != id
    }

    #[must_use]
    pub(crate) fn parent(&self, id: ResourceId) -> Option<ResourceId> {
        self.resources.get(id)?.parent
    }

    /// Iterator over strict ancestors (excludes `id` itself). Yields parent, grandparent, ..., up
    /// to the root.
    pub(crate) fn ancestors(&self, id: ResourceId) -> impl Iterator<Item = ResourceId> + '_ {
        std::iter::successors(self.parent(id), move |&ancestor| self.parent(ancestor))
    }

    /// Record `watch`, founded at `id`, after every number listed there. Panics where `id` is no
    /// live slot.
    pub(crate) fn attach_watch(&mut self, id: ResourceId, watch: WatchId) {
        self.resources.get_mut(id).expect("a watch attaches at a live slot").anchored.push(watch);
    }

    /// Forget `watch` at `id`; nothing where the slot is gone.
    pub(crate) fn detach_watch(&mut self, id: ResourceId, watch: WatchId) {
        if let Some(resource) = self.resources.get_mut(id) {
            resource.anchored.retain(|&mut anchored| anchored != watch);
        }
    }

    /// The numbers listed at `id`, in attach order: each watch anchored there, and each run kept
    /// past its watch there until it ends.
    pub(crate) fn anchored(&self, id: ResourceId) -> impl Iterator<Item = WatchId> + '_ {
        self.resources.get(id).into_iter().flat_map(|resource| resource.anchored.iter().copied())
    }

    /// Segment string of `id`, if the slot exists.
    ///
    /// The returned `&str` borrows the slot's owned `segment`, so it is invalidated by any `&mut
    /// self` Tree mutation or a reap of `id` — the borrow checker enforces this, so a
    /// name-then-mutate misuse is a compile error rather than a runtime hazard.
    #[must_use]
    pub(crate) fn name(&self, id: ResourceId) -> Option<&str> {
        Some(self.resources.get(id)?.segment.as_str())
    }

    /// The names that lead from `ancestor` down to `id`, `id`'s own last: none where `id` is
    /// `ancestor`, and `None` where `id` lies outside it or is gone.
    #[must_use]
    pub(crate) fn names_between(
        &self, ancestor: ResourceId, id: ResourceId,
    ) -> Option<SmallVec<[&str; 8]>> {
        let mut names = SmallVec::new();
        let mut current = id;
        // Each step ascends, so the walk meets `ancestor` or passes the root within `id`'s depth:
        // the Tree holds no cycle, and a bound here would hide one.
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
    pub(crate) fn path_of(&self, id: ResourceId) -> Option<Arc<Path>> {
        self.resources.get(id).map(|resource| Arc::clone(&resource.path))
    }

    #[must_use]
    pub(crate) fn get(&self, id: ResourceId) -> Option<&Resource> {
        self.resources.get(id)
    }

    #[must_use]
    pub(crate) fn len(&self) -> usize {
        self.resources.len()
    }
}

#[cfg(test)]
mod tests {
    use super::{ClaimKey, Resource, Tree};
    use crate::testkit::PRESSURE;
    use proptest::prelude::*;
    use specter_core::testkit::entry_path;
    use specter_core::{
        AttachPath, ClassSet, EntryPath, ResourceId, ResourceKind, WatchFailure, WatchId,
    };
    use std::path::PathBuf;

    #[test]
    fn ensure_root_is_idempotent() {
        let mut tree = Tree::default();
        let resource1 = tree.ensure_root();
        let resource2 = tree.ensure_root();
        assert_eq!(resource1, resource2);
        assert_eq!(tree.len(), 1);
    }

    /// The slot of `/` stands a reap, under its one number, with nothing holding it.
    #[test]
    fn the_root_stands_a_reap_under_its_one_number() {
        let mut tree = Tree::default();
        let root = tree.ensure_root();
        assert!(!tree.try_reap(root));
        assert_eq!(tree.ensure_root(), root);
    }

    #[test]
    fn ensure_child_creates_and_is_idempotent() {
        let mut tree = Tree::default();
        let parent = tree.ensure_root();
        let resource1 = tree.ensure_child(parent, "child").expect("parent is live");
        let resource2 = tree.ensure_child(parent, "child").expect("parent is live");
        assert_eq!(resource1, resource2);
    }

    #[test]
    fn ensure_child_returns_none_for_reaped_id() {
        let mut tree = Tree::default();
        let parent = tree.ensure_path(&tree_path("/p"));
        assert!(tree.try_reap(parent));
        assert_eq!(tree.ensure_child(parent, "child"), None);
    }

    /// The slotmap null key names no slot, as a reaped id names none.
    #[test]
    fn ensure_child_returns_none_for_default_id() {
        let mut tree = Tree::default();
        assert_eq!(tree.ensure_child(ResourceId::default(), "child"), None);
    }

    /// A claim asks where no bound watch stands — on a slot no claim held, even for no class, and
    /// on a departed or a refused one, however often, until an answer binds it.
    #[test]
    fn a_claim_asks_where_no_bound_watch_stands() {
        let mut tree = Tree::default();
        let resource = tree.ensure_root();
        let watch = WatchId::default();
        let (anchor, prefix) = (ClaimKey::Anchor(watch), ClaimKey::Prefix(watch));
        let none = ClassSet::EMPTY;
        assert!(tree.claim(resource, anchor, none), "a slot no claim held");
        assert!(!tree.claim(resource, prefix, none), "a bound watch, its union standing");
        tree.depart(resource);
        assert!(tree.claim(resource, prefix, none), "a departed slot");
        assert!(tree.claim(resource, prefix, none), "its answer awaited");
        tree.bind(resource, ResourceKind::Dir);
        assert!(!tree.claim(resource, prefix, none), "bound by the answer");
        let _ = tree.refuse(resource, PRESSURE);
        assert!(tree.claim(resource, prefix, none), "a refused slot");
    }

    /// A claim asks where the union moves, its own mask replaced in it.
    #[test]
    fn a_claim_asks_where_the_union_moves() {
        let mut tree = Tree::default();
        let resource = tree.ensure_root();
        let watch = WatchId::default();
        let (anchor, prefix) = (ClaimKey::Anchor(watch), ClaimKey::Prefix(watch));
        let union = |tree: &Tree| tree.get(resource).map(Resource::events_union);
        let _ = tree.claim(resource, anchor, ClassSet::CONTENT);
        assert!(tree.claim(resource, prefix, ClassSet::STRUCTURE));
        assert_eq!(union(&tree), Some(ClassSet::CONTENT | ClassSet::STRUCTURE));
        assert!(tree.claim(resource, prefix, ClassSet::CONTENT));
        assert_eq!(union(&tree), Some(ClassSet::CONTENT));
    }

    /// A claim whose holder reads the slot's entry asks when it arrives, whatever stands: an anchor's
    /// and a descendant's, beside a bound watch whose union stands. The same claim again does not.
    #[test]
    fn a_claim_that_reads_its_entry_asks_when_it_arrives() {
        let mut tree = Tree::default();
        let resource = tree.ensure_root();
        let watch = WatchId::default();
        let _ = tree.claim(resource, ClaimKey::Prefix(watch), ClassSet::CONTENT);
        for key in [ClaimKey::Anchor(watch), ClaimKey::Descendant(watch)] {
            assert!(tree.claim(resource, key, ClassSet::CONTENT), "{key:?} arrives");
            assert!(!tree.claim(resource, key, ClassSet::CONTENT), "{key:?} again");
        }
    }

    /// A release narrows the union only on a bound slot, and owes nothing where the union stands or
    /// the key held no claim.
    #[test]
    fn a_release_narrows_only_a_bound_slot() {
        let mut tree = Tree::default();
        let resource = tree.ensure_root();
        let watch = WatchId::default();
        let (anchor, prefix, view) =
            (ClaimKey::Anchor(watch), ClaimKey::Prefix(watch), ClaimKey::Descendant(watch));
        let _ = tree.claim(resource, anchor, ClassSet::CONTENT);
        let _ = tree.claim(resource, prefix, ClassSet::STRUCTURE);
        let _ = tree.claim(resource, view, ClassSet::STRUCTURE);
        assert!(!tree.release(resource, view), "the union stands");
        assert!(!tree.release(resource, view), "a claim not held");
        assert!(tree.release(resource, prefix), "the union narrows");
        assert_eq!(tree.get(resource).map(Resource::events_union), Some(ClassSet::CONTENT));
        let _ = tree.claim(resource, prefix, ClassSet::STRUCTURE);
        tree.depart(resource);
        assert!(!tree.release(resource, prefix), "an unbound slot");
    }

    /// The last claim's release lets the watch go whatever the slot's mark: the sensor keeps the
    /// watch of an object renamed away until then.
    #[test]
    fn the_last_release_lets_the_watch_go_whatever_the_mark() {
        let mut tree = Tree::default();
        let resource = tree.ensure_root();
        let key = ClaimKey::Anchor(WatchId::default());
        let _ = tree.claim(resource, key, ClassSet::CONTENT);
        assert!(tree.release(resource, key), "a bound slot");
        let _ = tree.claim(resource, key, ClassSet::CONTENT);
        tree.depart(resource);
        assert!(tree.release(resource, key), "a departed slot");
    }

    /// A claimed slot is departed from its departure to the answer that binds it, or the release
    /// that leaves it unclaimed; a slot no claim holds never is.
    #[test]
    fn a_slot_is_departed_until_an_answer_or_its_last_release() {
        let mut tree = Tree::default();
        let resource = tree.ensure_root();
        let key = ClaimKey::Descendant(WatchId::default());
        let departed = |tree: &Tree| tree.departed().collect::<Vec<_>>();
        tree.depart(resource);
        assert_eq!(departed(&tree), [], "a slot no claim holds");
        let _ = tree.claim(resource, key, ClassSet::CONTENT);
        tree.depart(resource);
        assert_eq!(departed(&tree), [resource]);
        let _ = tree.claim(resource, key, ClassSet::CONTENT);
        assert_eq!(departed(&tree), [resource], "a claim asks, and binds nothing");
        tree.bind(resource, ResourceKind::Dir);
        assert_eq!(departed(&tree), [], "an answer binds it");
        tree.depart(resource);
        let _ = tree.release(resource, key);
        assert_eq!(departed(&tree), [], "the last release");
    }

    /// A claimed slot is bound until its object departs or its watch is refused, and again once an
    /// answer binds it; a slot no claim holds never is.
    #[test]
    fn a_claimed_slot_is_bound_until_a_departure_or_a_refusal() {
        let mut tree = Tree::default();
        let resource = tree.ensure_root();
        let key = ClaimKey::Descendant(WatchId::default());
        let bound = |tree: &Tree| tree.bound().collect::<Vec<_>>();
        assert_eq!(bound(&tree), [], "a slot no claim holds");
        let _ = tree.claim(resource, key, ClassSet::CONTENT);
        assert_eq!(bound(&tree), [resource]);
        tree.depart(resource);
        assert_eq!(bound(&tree), [], "departed");
        tree.bind(resource, ResourceKind::Dir);
        assert_eq!(bound(&tree), [resource], "an answer binds it");
        let _ = tree.refuse(resource, PRESSURE);
        assert_eq!(bound(&tree), [], "refused");
    }

    /// A slot in doubt is asked again at once, bound or refused, where a claim there reads its entry
    /// after its watch; one whose claims all read first is unbound, for the commit that shows it to
    /// ask, and a refusal there stands.
    #[test]
    fn a_slot_in_doubt_asks_now_where_no_read_would_and_is_left_to_its_commit_elsewhere() {
        let mut tree = Tree::default();
        let root = tree.ensure_root();
        let [anchored, viewed] =
            ["a", "v"].map(|name| tree.ensure_child(root, name).expect("a live /"));
        let watch = WatchId::default();
        let view = ClaimKey::Descendant(watch);
        let _ = tree.claim(anchored, ClaimKey::Anchor(watch), ClassSet::CONTENT);
        let _ = tree.claim(anchored, view, ClassSet::STRUCTURE);
        let _ = tree.claim(viewed, view, ClassSet::CONTENT);
        assert!(tree.reask(anchored));
        assert!(!tree.reask(viewed));
        assert_eq!(tree.departed().collect::<Vec<_>>(), [viewed], "left to its commit");
        assert_eq!(
            tree.bound().collect::<Vec<_>>(),
            [anchored],
            "an ask by no claim binds nothing"
        );
        for slot in [anchored, viewed] {
            let _ = tree.refuse(slot, PRESSURE);
        }
        assert!(tree.reask(anchored), "refused, no commit asks for it");
        assert!(!tree.reask(viewed));
        assert_eq!(tree.refusal(viewed), Some(PRESSURE), "refused still");
    }

    /// The kernel's last word of a slot is the one held: a refusal over a departure, and a departure
    /// over a refusal, which was of what the name held.
    #[test]
    fn a_refusal_and_a_departure_each_overwrite_the_other() {
        let mut tree = Tree::default();
        let resource = tree.ensure_root();
        let _ = tree.claim(resource, ClaimKey::Descendant(WatchId::default()), ClassSet::CONTENT);
        let held = |tree: &Tree| (tree.departed().count(), tree.refusal(resource));
        tree.depart(resource);
        assert_eq!(held(&tree), (1, None));
        let _ = tree.refuse(resource, PRESSURE);
        assert_eq!(held(&tree), (0, Some(PRESSURE)));
        tree.depart(resource);
        assert_eq!(held(&tree), (1, None));
    }

    /// A refusal is news to a claimed slot whose last word was another: its first, one for another
    /// failure, and one after a bind or a departure. The same again is none.
    #[test]
    fn a_refusal_is_news_where_the_slots_last_word_was_another() {
        let mut tree = Tree::default();
        let resource = tree.ensure_root();
        let unwatchable = WatchFailure::Unwatchable { errno: 13 };
        assert!(!tree.refuse(resource, PRESSURE), "a slot no claim holds");
        let _ = tree.claim(resource, ClaimKey::Descendant(WatchId::default()), ClassSet::CONTENT);
        assert!(tree.refuse(resource, PRESSURE), "the first");
        assert!(!tree.refuse(resource, PRESSURE), "the same again");
        assert!(tree.refuse(resource, unwatchable), "another failure");
        tree.bind(resource, ResourceKind::Dir);
        assert!(tree.refuse(resource, unwatchable), "after a bind");
        tree.depart(resource);
        assert!(tree.refuse(resource, unwatchable), "after a departure");
    }

    /// A refusal stands past its slot's last claim, so that the next ask's is told from it, and goes
    /// with its slot.
    #[test]
    fn a_refusal_outlives_its_slots_claims_and_goes_with_its_slot() {
        let mut tree = Tree::default();
        let resource = tree.ensure_path(&tree_path("/a"));
        let key = ClaimKey::Anchor(WatchId::default());
        let _ = tree.claim(resource, key, ClassSet::CONTENT);
        let _ = tree.refuse(resource, PRESSURE);
        assert!(tree.release(resource, key), "the last release lets the watch go");
        assert_eq!(tree.refusal(resource), Some(PRESSURE));
        assert!(tree.claim(resource, key, ClassSet::CONTENT), "a claim that arrives asks");
        assert!(!tree.refuse(resource, PRESSURE), "and is refused as the last one was");
        let _ = tree.release(resource, key);
        assert!(tree.try_reap(resource), "a refusal holds no slot");
        assert_eq!(tree.refusal(resource), None);
    }

    #[test]
    fn a_stale_slot_owes_nothing() {
        let mut tree = Tree::default();
        let resource = tree.ensure_path(&tree_path("/a"));
        assert!(tree.try_reap(resource));
        let key = ClaimKey::Anchor(WatchId::default());
        tree.bind(resource, ResourceKind::Dir);
        tree.depart(resource);
        assert!(!tree.refuse(resource, PRESSURE));
        assert_eq!(tree.unbound().count(), 0, "a stale number takes no mark");
        assert!(!tree.reask(resource));
        assert!(!tree.claim(resource, key, ClassSet::CONTENT));
        assert!(!tree.release(resource, key));
    }

    fn any_segment() -> impl Strategy<Value = String> {
        "[a-zA-Z][a-zA-Z0-9_.-]{0,8}".prop_map(String::from)
    }

    proptest! {

        #[test]
        fn prop_find_round_trip(segment in any_segment()) {
            let mut tree = Tree::default();
            let root = tree.ensure_root();
            prop_assert!(tree.find(root, &segment).is_none());
            let id = tree.ensure_child(root, &segment).expect("a live /");
            prop_assert_eq!(tree.find(root, &segment), Some(id));
        }


        #[test]
        fn prop_rename_invalidates_id(
            old_segment in any_segment(),
            new_segment in any_segment(),
        ) {
            prop_assume!(old_segment != new_segment);
            prop_assume!(old_segment != "sibling" && new_segment != "sibling");
            let mut tree = Tree::default();
            let parent = tree.ensure_root();
            let _sibling = tree.ensure_child(parent, "sibling").expect("test live parent");
            let old_resource = tree
                .ensure_child(parent, &old_segment)
                .expect("test live parent");
            prop_assert!(tree.try_reap(old_resource));
            let new_resource = tree
                .ensure_child(parent, &new_segment)
                .expect("test live parent");
            prop_assert_ne!(old_resource, new_resource);
        }

        #[test]
        fn prop_path_of_inverse_of_walk(
            segments in proptest::collection::vec(any_segment(), 0..6),
        ) {
            let mut tree = Tree::default();
            let mut current = tree.ensure_root();
            let mut expected = PathBuf::from("/");
            for segment in &segments {
                current = tree.ensure_child(current, segment).expect("test live parent");
                expected.push(segment);
            }
            let actual = tree.path_of(current);
            prop_assert_eq!(actual.as_deref(), Some(expected.as_path()));
        }

        /// Forward regression guard for the segment-store growth class. Populate N distinct-segment
        /// children under a parent kept alive by a claim (so the reap cascade cannot take the parent
        /// out from under the assertion), then reap each child. Every child slot and every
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

            let mut tree = Tree::default();
            let parent = tree.ensure_path(&tree_path("/p"));
            let _ = tree.claim(
                parent,
                ClaimKey::Anchor(WatchId::default()),
                ClassSet::STRUCTURE,
            );
            let base_len = tree.len(); // `/` and the parent

            for segment in &segments {
                tree.ensure_child(parent, segment)
                    .expect("parent is anchored, never stale");
            }
            prop_assert_eq!(tree.len(), base_len + segments.len());
            prop_assert_eq!(tree.get(parent).unwrap().children.len(), segments.len());

            for segment in &segments {
                let id = tree.find(parent, segment).expect("just created");
                prop_assert!(tree.try_reap(id));
            }

            // Every child slot released; the parent retained only by its claim; the children map
            // fully drained.
            prop_assert_eq!(tree.len(), base_len);
            prop_assert!(tree.get(parent).unwrap().children.is_empty());
        }
    }

    #[test]
    fn try_reap_refused_with_children() {
        let mut tree = Tree::default();
        let parent = tree.ensure_path(&tree_path("/p"));
        let _child = tree.ensure_child(parent, "child").expect("test live parent");
        assert!(!tree.try_reap(parent), "parent with child must not reap");
        assert!(tree.get(parent).is_some());
    }

    /// Reaping a leaf unlinks it from its parent's `children`, which may leave the parent held by
    /// nothing. The cascade walks up and reaps each ancestor nothing holds any longer, stopping at
    /// the first one something still holds. With the slots `ensure_path` made above the leaf held
    /// only by the chain to it, the cascade frees every slot of the chain on a single `try_reap` of
    /// the leaf, and `/` stands.
    #[test]
    fn try_reap_cascades_through_ancestors_held_by_nothing() {
        let mut tree = Tree::default();
        let leaf = tree.ensure_path(&tree_path("/a/b"));
        let a = tree.parent(leaf).unwrap();
        let root = tree.parent(a).unwrap();

        assert!(tree.try_reap(leaf), "leaf reaps on the empty edge");

        assert!(tree.get(leaf).is_none());
        assert!(tree.get(a).is_none(), "a cascaded — only the leaf held it");
        assert!(tree.get(root).is_some(), "the root stands, held by nothing");
    }

    /// The cascade stops at the first ancestor that still has any anchor — here, a sibling subtree.
    /// The intermediate ancestor shared by the reaped leaf and the surviving sibling stays alive.
    #[test]
    fn try_reap_cascade_halts_at_anchored_ancestor() {
        let mut tree = Tree::default();
        let root = tree.ensure_root();
        let mid = tree.ensure_child(root, "mid").expect("test live parent");
        let a = tree.ensure_child(mid, "a").expect("test live parent");
        let _b = tree.ensure_child(mid, "b").expect("test live parent");

        assert!(tree.try_reap(a), "a reaps — nothing of its own holds it");

        assert!(tree.get(a).is_none());
        assert!(tree.get(mid).is_some(), "mid still has sibling `b` as a child — cascade halts");
        assert!(tree.get(root).is_some());
    }

    /// Multi-claimant retention: a slot held only by a co-resident claim survives the reap of one
    /// claim. The cascade does not fire because the slot itself never becomes empty.
    #[test]
    fn try_reap_refused_with_live_claim() {
        let mut tree = Tree::default();
        let id = tree.ensure_path(&tree_path("/a"));
        let _ = tree.claim(id, ClaimKey::Anchor(WatchId::default()), ClassSet::STRUCTURE);
        assert!(!tree.try_reap(id), "a live claim holds the slot");
        assert!(tree.get(id).is_some());
    }

    #[test]
    fn ancestors_walks_to_root() {
        let mut tree = Tree::default();
        let resource0 = tree.ensure_root();
        let resource1 = tree.ensure_child(resource0, "a").expect("test live parent");
        let resource2 = tree.ensure_child(resource1, "b").expect("test live parent");
        let resource3 = tree.ensure_child(resource2, "c").expect("test live parent");

        let chain: Vec<_> = tree.ancestors(resource3).collect();
        assert_eq!(chain, vec![resource2, resource1, resource0]);
    }

    #[test]
    fn names_between_lead_down_from_the_ancestor() {
        let mut tree = Tree::default();
        let d = tree.ensure_path(&tree_path("/a/b/c/d"));
        let a = tree.ensure_path(&tree_path("/a"));
        assert_eq!(tree.names_between(a, d).as_deref(), Some(&["b", "c", "d"][..]));
        assert_eq!(tree.names_between(d, d).as_deref(), Some(&[][..]));
    }

    #[test]
    fn names_between_miss_a_slot_outside_the_ancestor_or_gone() {
        let mut tree = Tree::default();
        let b = tree.ensure_path(&tree_path("/a/b"));
        let c = tree.ensure_path(&tree_path("/a/c"));
        let a = tree.parent(b).expect("b lies under a");
        assert_eq!(tree.names_between(a, b).as_deref(), Some(&["b"][..]));
        assert!(tree.names_between(b, a).is_none(), "a lies above b: its walk up passes the root");
        assert_eq!(tree.names_between(a, c).as_deref(), Some(&["c"][..]));
        assert!(tree.try_reap(c));
        assert!(tree.names_between(a, c).is_none(), "c is gone");
    }

    #[test]
    fn path_of_returns_none_for_stale_id() {
        let mut tree = Tree::default();
        let id = tree.ensure_path(&tree_path("/a"));
        assert!(tree.try_reap(id));
        assert!(tree.path_of(id).is_none());
    }

    fn tree_path(path: &str) -> AttachPath {
        AttachPath::parse(path).expect("an absolute path")
    }

    #[test]
    fn ensure_path_creates_each_slot_from_the_root() {
        let mut tree = Tree::default();
        let leaf = tree.ensure_path(&tree_path("/a/b"));

        assert_eq!(tree.name(leaf), Some("b"));
        let a = tree.parent(leaf).unwrap();
        let root = tree.parent(a).unwrap();
        assert!(tree.parent(root).is_none(), "`/` has no parent");
    }

    /// A path under a base resolves to the slot that ends it; the base's own entry, of no segment,
    /// resolves to the base; a path whose slot on the way is gone finds none.
    #[test]
    fn a_path_under_a_base_resolves_to_its_slot_the_empty_one_to_the_base() {
        let mut tree = Tree::default();
        let base = tree.ensure_path(&tree_path("/w"));
        let _ = tree.claim(base, ClaimKey::Anchor(WatchId::default()), ClassSet::STRUCTURE);
        let dir = tree.ensure_child(base, "d").expect("a live base");
        let file = tree.ensure_child(dir, "f").expect("a live directory");
        let relative = entry_path("d/f");
        assert_eq!(tree.find_descendant(base, &relative), Some(file));
        assert_eq!(tree.find_descendant(base, &EntryPath::BASE), Some(base));
        assert!(tree.try_reap(file), "nothing holds the file or its directory");
        assert_eq!(tree.find_descendant(base, &relative), None, "its directory's slot is gone");
    }
}
