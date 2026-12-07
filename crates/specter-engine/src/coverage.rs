//! The coverage relation, its proof-object refinement, and the reconfirm query derived from it.
//!
//! [`classify`] walks the segment chain from `profile.resource` (the anchor) down to the candidate
//! `target`, delegating each prefix's in-scope test to [`specter_core::ScanConfig::accepts`] — the
//! single source of the scope predicate, shared with the walker — then refines the admitted case by
//! the shape's recursion edge ([`specter_core::ScanConfig::descends_into`]) into [`CoverageClass`].
//! The classification decides whether an `FsEvent` at `R` drives `P`'s burst. [`covers`] is the
//! boolean projection (`!= Outside`) the chain queries and external consumers keep.
//!
//! [`nearest_covering_ancestor`] is the transitive derivation of [`covers`], and
//! [`holding_descendants`] (via [`chain_reaches`]) is the pure query answering, fresh at each consult
//! point, "which strict-descendant Profiles that hold their covering ancestors still cover this one?"
//! — whether there is a first ([`has_holding_descendant`]) is the condition a `Draining` burst is
//! released on. Evaluating it as a query rather than maintaining it as a counter is what makes it
//! robust to mid-burst topology moves; the rationale lives on [`holding_descendants`].
//!
//! Two consults are hot, which is why every entry point threads a caller-owned [`ScanPath`] scratch
//! instead of allocating per call: per-event routing ([`covering_profiles`], once per delivered
//! `FsEvent`) and the per-fire Draining gate (`Engine::conclude` consults [`has_holding_descendant`]
//! on **every natural fire**, not only the rarer `finish_burst_to_idle` Draining sweep). Engine
//! callers pass `Engine.coverage_scratch`, but `show`'s, which holds the engine shared and is not
//! hot, a fresh one ([`crate::Engine::holders`]); tests hold a local. The same economy drives the
//! walk shape: the upward-walking queries collect the target's segment chain once and classify every
//! candidate Profile against its suffix ([`classify_chain`]), rather than re-walking target → anchor
//! per candidate.

use smallvec::SmallVec;
use specter_core::{
    Profile, ProfileId, ProfileMap, ProfileState, Resource, ResourceId, ResourceKind, ScanConfig,
    ScanPath, Tree,
};
use std::borrow::BorrowMut;

/// Where `target` sits relative to `profile`'s **proof object** — the `(path, attribute)` cells that
/// actually fold into `dir_hash` / `leaf_hash` — not merely whether the scope predicate admits it.
///
/// - [`Self::Outside`] — some prefix on the anchor → target chain fails
///   [`specter_core::ScanConfig::accepts`] (or the chain is stale / doesn't reach the anchor). The
///   target contributes nothing to this Profile.
/// - [`Self::Boundary`] — admitted at every prefix, but the scan shape does not descend below it.
///   **Dir-only by construction**: a covered Dir at depth `d` with `descends_into(d)` false. The
///   walker records such a Dir as `DirChild::Uncovered(fs_id)`, so the proof object folds only its
///   *identity* where the parent enumerated it — member churn inside it is invisible to every
///   verdict. A Dir at the `max_depth` rim and every `MatchChain` terminus Dir land here.
/// - [`Self::Interior`] — the proof object observes the node's content: the anchor (depth 0,
///   unconditionally), every covered Leaf (`leaf_hash` folds where the parent enumerated it — a
///   leaf's interior *is* its content), and every covered Dir the shape descends into.
///
/// Neither the pre-fire target nor the watch a commit asks for reads this classification: both read
/// what the snapshot listed. The chain queries ([`nearest_covering_ancestor`] / [`chain_reaches`])
/// deliberately stay on boolean [`covers`]: a minted Profile's anchor sits on the discovery Profile's
/// terminus slot — `Boundary` for the discovery Profile — and minted bursts gate outer Profiles
/// *through* the discovery Profile by resolving their chain across exactly that boundary coverage.
/// Lifting the classification into the chain queries would sever the gate.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum CoverageClass {
    Outside,
    Boundary,
    Interior,
}

/// True iff `profile` would scan `target` given its `ScanConfig` — the boolean projection of
/// `classify` (`!= Outside`).
///
/// The chain queries (`nearest_covering_ancestor` / `chain_reaches`) and cross-crate consumers read
/// coverage at this granularity.
#[must_use]
pub fn covers(profile: &Profile, target: ResourceId, tree: &Tree, scratch: &mut ScanPath) -> bool {
    !matches!(classify(profile, target, tree, scratch), CoverageClass::Outside)
}

/// Classify `target` against `profile`'s proof object — see [`CoverageClass`] for the vocabulary.
///
/// The slot is classified as it is now: its kind, an unprobed slot collapsed to File-shape
/// ([`Resource::kind_or_file`]), which lands it on `Interior` — deliberately conservative toward
/// driving (the probe and the target clamp sort out what the slot really is).
///
/// **Depth-0 (`target == profile.resource`).** Always [`CoverageClass::Interior`]. The anchor is
/// part of the Profile's scope by construction — an `FsEvent` at the anchor reaches the anchor's
/// Profile, so coverage at the anchor is unconditional. [`specter_core::ScanConfig::accepts`]
/// bypasses every filter at depth 0 by the same rule.
///
/// **Descendants.** Build the cumulative relative path segment-by-segment from `profile.resource`
/// to `target`, calling `accepts` at each prefix. Intermediate prefixes are typed
/// [`ResourceKind::Dir`] (the Tree invariant: a non-Dir parent can't have children); the final prefix
/// tests as the slot's kind. A failure at any prefix short-circuits to [`CoverageClass::Outside`];
/// an admitted directory then forks `Interior` / `Boundary` on the recursion edge at its own depth
/// ([`classify_chain`]).
///
/// Per-prefix evaluation through the same predicate the walker consumes is what makes
/// pattern/exclude/depth/hidden semantics co-evolve across the two callers. Drift is structurally
/// impossible only because both also measure from the same origin: this builds each prefix's `rel`
/// from the anchor, and the walker measures every dirent from the anchor shipped on
/// `ProbeRequest::Subtree`'s `anchor_path` — same predicate body, same basis. A walker measuring
/// `rel` from a deeper recursion root would silently diverge here.
///
/// Returns [`CoverageClass::Outside`] if `target` is not on the descendant chain of
/// `profile.resource` (sibling, ancestor, or unrelated subtree), or if any node along the chain is
/// stale (its `ResourceId` no longer names a live slot).
#[must_use]
pub(crate) fn classify(
    profile: &Profile, target: ResourceId, tree: &Tree, scratch: &mut ScanPath,
) -> CoverageClass {
    let anchor = profile.resource();

    if target == anchor {
        return CoverageClass::Interior;
    }
    let target_kind = tree.get(target).map_or(ResourceKind::File, Resource::kind_or_file);

    // Walk target → ancestor chain to anchor, collecting segments in target-to-root order — the order
    // [`classify_chain`] consumes. Inline cap of 8 covers typical source-tree depths from a workspace
    // anchor (`src/foo/bar/baz/qux/file.rs` is 6 deep); cap 4 spilled on every such path.
    //
    // Termination relies on the `Tree` acyclicity invariant: each `parent()` step strictly ascends,
    // so the walk reaches `anchor` or bottoms out at a root (`None`) in at most `depth(target)`
    // steps. Intentionally not depth-bounded — a defensive cap here would mask a real
    // `Tree`-construction cycle bug instead of surfacing it (mirrors `snapshot::ancestor_chain`).
    let mut rev: SmallVec<[&str; 8]> = SmallVec::new();
    let mut current = target;
    loop {
        let Some(resource) = tree.get(current) else {
            return CoverageClass::Outside;
        };
        let Some(segment_str) = tree.name(current) else {
            return CoverageClass::Outside;
        };
        rev.push(segment_str);
        match resource.parent() {
            Some(parent) if parent == anchor => break,
            Some(parent) => current = parent,
            None => return CoverageClass::Outside,
        }
    }
    classify_chain(profile.config(), &rev, target_kind, scratch)
}

/// Fold the admission predicate over one anchor → target segment chain, then refine the admitted
/// case by the recursion edge — the classification kernel shared by [`classify`],
/// [`covering_profiles`], and [`nearest_covering_ancestor`]. The chain is **target-to-root order**
/// (the natural order an upward Tree walk collects; the fold iterates it reversed), and **non-empty**
/// — depth 0 is each caller's own anchor arm, [`CoverageClass::Interior`] unconditionally.
///
/// Intermediate prefixes test as [`ResourceKind::Dir`] (the Tree invariant: a non-Dir parent has no
/// children); the final prefix — the deepest segment, `chain_rev[0]` — tests as `target_kind`.
fn classify_chain(
    config: &ScanConfig, chain_rev: &[&str], target_kind: ResourceKind, scratch: &mut ScanPath,
) -> CoverageClass {
    debug_assert!(
        !chain_rev.is_empty(),
        "classify_chain: empty chain — depth 0 is the caller's anchor arm",
    );
    // One incremental build into the caller-owned `scratch` (capacity retained across calls;
    // `clear()` per call so the cross-call residue is never observable). An early `return` mid-walk
    // leaves `scratch` dirty; the next entry's `clear()` is the reset.
    scratch.clear();
    for (i, seg) in chain_rev.iter().enumerate().rev() {
        scratch.push(seg);
        let kind = if i == 0 { target_kind } else { ResourceKind::Dir };
        if !config.accepts(scratch, kind) {
            return CoverageClass::Outside;
        }
    }

    // Every prefix admitted. A non-Dir target is its own proof object (`leaf_hash` folds where the
    // parent enumerated it); an admitted Dir forks on the recursion edge at its own depth — the shape
    // descends into it (its entries fold) or it is a boundary (only its `fs_id` folds).
    //
    // The edge is read with `same_device` pinned true: the engine's `Tree` slots carry no device,
    // so a mount root inside a subtree watch classifies `Interior` here while the walker lists it
    // `Uncovered`. Its own watch registers no class for this Profile, but where another claim on
    // the slot registers some, a change at the mount's root wakes this Profile too, and its walk —
    // rooted at the directory listing the mount — finds nothing that changed.
    if !matches!(target_kind, ResourceKind::Dir) || config.descends_into(scratch.depth(), true) {
        CoverageClass::Interior
    } else {
        CoverageClass::Boundary
    }
}

/// Resolve the nearest covering ancestor Profile of `child` — the derivation companion to [`covers`],
/// and the **query core** of a `Draining` burst's release.
///
/// Walks Resource ancestors of `child.resource`; at each ancestor Resource, picks the smallest
/// covering [`ProfileId`] for a deterministic tie-break. Returns `None` for root Profiles whose
/// ancestor chain holds no covering Profile.
///
/// "Nearest ancestor *Profile*, not Resource" is the easy mistake: a Resource ancestor with no
/// Profile is skipped; the walk continues to the next Resource ancestor.
///
/// **One upward pass.** The ascent collects the child-anchor-relative segment chain as it climbs,
/// so every candidate at a height-`h` ancestor classifies against the already-collected `&segs[..h]`
/// ([`classify_chain`]) instead of re-walking child → ancestor per candidate. The consult sits under
/// the per-fire Draining gate ([`chain_reaches`] re-enters this per chain hop), where a per-candidate
/// re-walk would be quadratic in depth on co-covered trees; `scratch` is caller-threaded for the
/// same reason (see the module doc).
///
/// **Pure, never cached.** The result is a total function of `(tree, profiles, child)` — no peer
/// state, no stored edge (`scratch` is workspace, not state: its contents never survive observably).
/// It is not cached into a per-Profile `parent_profile` edge: a refcount keyed on a recomputable
/// derivation cannot be kept balanced across mid-burst topology moves. The derivation stands alone:
/// [`chain_reaches`] climbs it hop-by-hop and [`has_holding_descendant`] evaluates the reconfirm
/// predicate fresh from it. `pub(crate)` — engine-internal; no cross-crate consumer.
///
/// Each `child → result` step is a strict Resource-ancestor move (the ascent starts at
/// `child.resource`'s parent, and the same-Resource co-anchor case is excluded), so iterating it
/// ([`chain_reaches`]) terminates structurally — a cycle is unrepresentable, with no self-edge
/// assertion needed.
#[must_use]
pub(crate) fn nearest_covering_ancestor(
    tree: &Tree, profiles: &ProfileMap, child: ProfileId, scratch: &mut ScanPath,
) -> Option<ProfileId> {
    let child_resource = profiles.get(child)?.resource();
    // Live observation is the only kind authority on this path — the same `kind_or_file` collapse
    // `covers` applies (see `classify`'s kind-authority contract).
    let target_kind = tree.get(child_resource).map_or(ResourceKind::File, Resource::kind_or_file);
    let mut segs: SmallVec<[&str; 8]> = SmallVec::new();
    let mut current = child_resource;
    loop {
        let parent = tree.parent(current)?;
        // A live slot always carries its segment; `None` means `current` went stale, which a `&Tree`
        // walk cannot produce — and nothing above could classify across the gap anyway.
        segs.push(tree.name(current)?);
        let nearest = profiles
            .at(parent)
            .filter(|&profile| profile != child)
            .filter(|&profile| {
                profiles.get(profile).is_some_and(|p| {
                    !matches!(
                        classify_chain(p.config(), &segs, target_kind, scratch),
                        CoverageClass::Outside
                    )
                })
            })
            .min();
        if nearest.is_some() {
            return nearest;
        }
        current = parent;
    }
}

/// Walk `resource` and its strict ancestors looking for Profiles whose [`classify`] is not `Outside`
/// for `resource`, pairing each with its [`CoverageClass`] — the per-Profile class feeds the routing
/// guard's proof-relevance fork (the same slot can be `Interior` for one Profile and `Boundary` for
/// a co-located other). Returns matches in encounter order. `pub(crate)` — the sole caller is
/// `Engine::on_fs_event`; a coverage derivation co-located with [`covers`] /
/// [`nearest_covering_ancestor`].
///
/// **Pending and Parked Profiles are filtered at the source — load-bearing routing policy, not
/// belt-and-braces.** Neither holds an anchor-side `watch_demand` of its own (a Pending descent's
/// prefix carries it via [`specter_core::ContribKey::DescentPrefix`]; a park holds nothing), but
/// the anchor *slot* can stay kernel-watched through a co-claimer — another Profile's
/// `watch_root_parent` claim, a co-anchored Profile, a descent prefix — so events at it do pass the
/// head guard and would otherwise dispatch here: an unfiltered park would run a full unanchored fire
/// cycle off its `Idle`-shaped burst fork. Events at a descent prefix route via
/// `classify_event_carriers` / `on_descent_event`; events at a parked anchor's slot route via the
/// same scan's recovery arm. Filtering here makes the routing contract explicit: covering-Profile
/// dispatch (Standard burst, anchor terminal event) only sees Profiles with a materialized anchor.
#[must_use]
pub(crate) fn covering_profiles(
    tree: &Tree, profiles: &ProfileMap, resource: ResourceId, scratch: &mut ScanPath,
) -> SmallVec<[(ProfileId, CoverageClass); 2]> {
    let target_kind = tree.get(resource).map_or(ResourceKind::File, Resource::kind_or_file);
    let mut out: SmallVec<[(ProfileId, CoverageClass); 2]> = SmallVec::new();

    // One upward pass: the ascent collects the segment chain once (target-to-root, the order
    // `classify_chain` consumes), so the candidates at a height-`h` ancestor classify against
    // `&segs[..h]` — their own anchor-relative suffix — instead of re-walking resource → anchor per
    // Profile. This is the per-event routing entry, where the per-candidate re-walk would be
    // quadratic in depth on co-covered trees. No dedup pass is needed: a Profile is anchored at
    // exactly one Resource and the strict ascent visits each Resource once, so a ProfileId cannot
    // repeat across the walk.
    let mut segs: SmallVec<[&str; 8]> = SmallVec::new();
    let mut current = Some(resource);
    while let Some(anchor) = current {
        for profile in profiles.at(anchor) {
            let Some(p) = profiles.get(profile) else {
                continue;
            };
            if matches!(p.state(), ProfileState::Pending(_) | ProfileState::Parked) {
                continue;
            }
            // Depth 0 — the event landed on this Profile's own anchor — is Interior by construction,
            // mirroring `classify`'s `target == anchor` arm.
            let class = if segs.is_empty() {
                CoverageClass::Interior
            } else {
                classify_chain(p.config(), &segs, target_kind, scratch)
            };
            if !matches!(class, CoverageClass::Outside) {
                out.push((profile, class));
            }
        }
        current = tree.parent(anchor);
        if current.is_some() {
            match tree.name(anchor) {
                Some(name) => segs.push(name),
                // A live slot always carries its segment; a miss means nothing above could classify
                // across the gap — stop ascending.
                None => break,
            }
        }
    }
    out
}

/// Each **strict-descendant** Profile of `ancestor`'s subtree that holds its covering ancestors
/// ([`Profile::holds_ancestors`]) **and** has `ancestor` on its transitive
/// [`nearest_covering_ancestor`] chain: what holds `ancestor`'s fire back. `scratch` is the caller's,
/// borrowed where it keeps one, or owned by the iterator.
///
/// A derived, never-cached query over the *transitive nearest-covering-ancestor chain* — **not**
/// the raw Tree subtree and **not** a single direct [`covers`] test (`covers` is not transitive: an
/// intermediate broader Profile keeps a deeper one on `ancestor`'s chain even where `ancestor`'s
/// own `max_depth`/`pattern` would exclude it). Evaluated fresh at each consult point — the
/// `Engine::conclude` Draining gate and the `finish_burst_to_idle` Draining sweep, which ask for a
/// first ([`has_holding_descendant`]), and `show`'s [`crate::Engine::holders`] — never accumulated,
/// so no mid-burst topology move can desynchronise it.
///
/// **Profile-major scan, never subtree-major.** Iterates the Profile map directly
/// ([`ProfileMap::iter`]), keeps each candidate that holds, then tests **strict** Tree-descendancy
/// of its anchor under `ancestor.resource` by an upward parent walk ([`Tree::ancestors`], which
/// starts above the candidate's own anchor). The strict test fails for `ancestor` itself and for
/// any co-anchor Profile sharing its slot — matching the old refcount never self-counting. Strict
/// descendancy is a sound superset of `{D : ancestor ∈ chain(D)}` (every
/// [`nearest_covering_ancestor`] hop is a strict Resource-ancestor move, so a contributing
/// `D.resource` is necessarily a Tree-descendant of `ancestor.resource`); [`chain_reaches`] is the
/// exact filter, each witness yielded as it is found.
///
/// Profile-major (`O(profiles × depth)`), not subtree-major (`O(covered slots)`): this consult is
/// hot — `Engine::conclude` runs it on **every** natural fire — and a Tree-subtree walk visited every
/// covered Resource slot beneath the anchor (with `has_per_file_fds`, every covered *file* slot)
/// even when no Profile sat below. The query is existential, so the changed iteration order is
/// unobservable, and freshness — the load-bearing property — is untouched. With the superset producer
/// now `O(depth)`, [`chain_reaches`] re-deriving [`nearest_covering_ancestor`] per hop is the
/// dominant per-witness cost; fine at Profile cardinalities.
///
/// A pattern's own burst holds no one, for it runs no command; [`chain_reaches`] stays
/// shape-agnostic, so a mid-burst **minted** descendant still holds the outer ancestor, resolving
/// its chain *through* the discovery Profile.
pub(crate) fn holding_descendants<'a>(
    tree: &'a Tree, profiles: &'a ProfileMap, ancestor: ProfileId,
    mut scratch: impl BorrowMut<ScanPath>,
) -> impl Iterator<Item = ProfileId> {
    let root = profiles.get(ancestor).map(Profile::resource);
    root.map(move |root| {
        profiles.iter().filter_map(move |(descendant, profile)| {
            // The hold first; then the strict-descendancy superset test — an upward parent walk that
            // starts above `descendant`'s own anchor, so `root` and its co-anchors fail it; and only
            // then `chain_reaches`, the exact filter and costliest term, gated last.
            (profile.holds_ancestors()
                && tree.ancestors(profile.resource()).any(|resource| resource == root)
                && chain_reaches(tree, profiles, descendant, ancestor, scratch.borrow_mut()))
            .then_some(descendant)
        })
    })
    .into_iter()
    .flatten()
}

/// Whether anything holds `ancestor`'s fire back: the first of [`holding_descendants`], the condition
/// a `Draining` burst is released on once it goes false.
pub(crate) fn has_holding_descendant(
    tree: &Tree, profiles: &ProfileMap, ancestor: ProfileId, scratch: &mut ScanPath,
) -> bool {
    holding_descendants(tree, profiles, ancestor, scratch).next().is_some()
}

/// True iff `ancestor` lies on `descendant`'s transitive [`nearest_covering_ancestor`] chain — i.e.
/// climbing `descendant → nca(descendant) → nca(nca(descendant)) → …` reaches `ancestor`. This is
/// exactly the chain the deleted `propagate` walked via the cached `parent_profile` edge (that edge
/// *was* `nearest_covering_ancestor`'s result), recomputed fresh.
///
/// Terminates structurally: every hop is a strict Resource-ancestor move (see
/// [`nearest_covering_ancestor`]), so the climb is bounded by `descendant`'s Tree depth and a cycle
/// cannot form. A `descendant == ancestor` call (not produced by [`holding_descendants`]' strict
/// walk, but well-defined) returns `false`: the chain is strictly above `descendant`.
fn chain_reaches(
    tree: &Tree, profiles: &ProfileMap, descendant: ProfileId, ancestor: ProfileId,
    scratch: &mut ScanPath,
) -> bool {
    let mut current = descendant;
    while let Some(parent) = nearest_covering_ancestor(tree, profiles, current, scratch) {
        if parent == ancestor {
            return true;
        }
        current = parent;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{MAX_SETTLE, NO_EVENTS};
    use specter_core::{
        GlobPattern, Profile, ProfileIdentity, ProfileMap, ResourceKind, ResourceRole, SubtreeScan,
        SubtreeScanBuilder,
    };
    use std::num::NonZeroU32;
    use std::time::{Duration, Instant};

    /// Mark `resource`'s `ResourceKind` so the pattern check has a stable answer.
    fn mark(tree: &mut Tree, resource: ResourceId, kind: ResourceKind) {
        tree.set_kind(resource, kind);
    }

    /// The subtree `Profile` fixture: `scan` under the supplied `max_settle`, `NO_EVENTS`, `SETTLE`,
    /// unclassified kind; a chain's is [`anchor_chain`]'s. Coverage is a pure function of `(resource,
    /// config)`; the other identity axes are held constant so every test reads as a config-shape
    /// variation.
    fn profile_with(resource: ResourceId, scan: SubtreeScan, max_settle: Duration) -> Profile {
        Profile::new(resource, ProfileIdentity::new(scan, max_settle, NO_EVENTS), None)
    }

    /// [`profile_with`] at the canonical `MAX_SETTLE` — the dominant shape. Tests that need two
    /// co-located Profiles fork identity through `profile_with`'s explicit `max_settle` instead.
    fn profile_at(resource: ResourceId, scan: SubtreeScan) -> Profile {
        profile_with(resource, scan, MAX_SETTLE)
    }

    /// Anchor a Profile with the supplied `SubtreeScan`. Caller still owns the `Tree` (and any
    /// descendant Resources they attach).
    fn anchor(
        tree: &mut Tree, segment: &str, builder: SubtreeScanBuilder,
    ) -> (ResourceId, Profile) {
        let resource = tree.ensure_root(segment, ResourceRole::User);
        mark(tree, resource, ResourceKind::Dir);
        (resource, profile_at(resource, builder.build()))
    }

    fn glob(src: &str) -> GlobPattern {
        GlobPattern::compile(src).expect("test glob compiles")
    }

    #[test]
    fn target_equals_anchor_dir_is_covered() {
        let mut tree = Tree::new();
        let (anchor, profile) = anchor(&mut tree, "root", SubtreeScan::builder());
        assert!(covers(&profile, anchor, &tree, &mut ScanPath::default()));
    }

    #[test]
    fn target_equals_anchor_file_is_covered_no_pattern() {
        let mut tree = Tree::new();
        let resource = tree.ensure_root("log.txt", ResourceRole::User);
        mark(&mut tree, resource, ResourceKind::File);
        let p = profile_at(resource, SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build());
        assert!(covers(&p, resource, &tree, &mut ScanPath::default()));
    }

    #[test]
    fn target_equals_anchor_file_is_covered_with_pattern() {
        // Depth-0 bypasses the pattern check. The user anchored here; the file is part of the
        // Profile's scope by construction.
        let mut tree = Tree::new();
        let resource = tree.ensure_root("log.txt", ResourceRole::User);
        mark(&mut tree, resource, ResourceKind::File);
        let p = profile_at(
            resource,
            SubtreeScan::builder().pattern(glob("*.rs")).max_depth(NonZeroU32::new(1)).build(),
        );
        assert!(covers(&p, resource, &tree, &mut ScanPath::default()));
    }

    #[test]
    fn target_outside_anchor_subtree_is_uncovered() {
        let mut tree = Tree::new();
        let (_anchor, profile) = anchor(&mut tree, "root", SubtreeScan::builder());
        let sibling = tree.ensure_root("sibling", ResourceRole::User);
        mark(&mut tree, sibling, ResourceKind::Dir);
        assert!(!covers(&profile, sibling, &tree, &mut ScanPath::default()));
    }

    #[test]
    fn ancestor_is_uncovered() {
        // covers(P, R) when R is an ancestor of P.resource — not on the descendant chain, returns
        // false.
        let mut tree = Tree::new();
        let parent = tree.ensure_root("parent", ResourceRole::User);
        mark(&mut tree, parent, ResourceKind::Dir);
        let anchor =
            tree.ensure_child(parent, "anchor", ResourceRole::User).expect("test live parent");
        mark(&mut tree, anchor, ResourceKind::Dir);
        let profile = profile_at(anchor, SubtreeScan::builder().build());
        assert!(!covers(&profile, parent, &tree, &mut ScanPath::default()));
    }

    #[test]
    fn recursive_true_covers_deep_descendants() {
        let mut tree = Tree::new();
        let (root, profile) = anchor(&mut tree, "root", SubtreeScan::builder());
        let a = tree.ensure_child(root, "a", ResourceRole::User).expect("test live parent");
        mark(&mut tree, a, ResourceKind::Dir);
        let b = tree.ensure_child(a, "b", ResourceRole::User).expect("test live parent");
        mark(&mut tree, b, ResourceKind::Dir);
        let c = tree.ensure_child(b, "c.rs", ResourceRole::User).expect("test live parent");
        mark(&mut tree, c, ResourceKind::File);
        assert!(covers(&profile, a, &tree, &mut ScanPath::default()));
        assert!(covers(&profile, b, &tree, &mut ScanPath::default()));
        assert!(covers(&profile, c, &tree, &mut ScanPath::default()));
    }

    #[test]
    fn recursive_false_covers_depth_one_only() {
        let mut tree = Tree::new();
        let (root, profile) =
            anchor(&mut tree, "root", SubtreeScan::builder().max_depth(NonZeroU32::new(1)));
        let a = tree.ensure_child(root, "a", ResourceRole::User).expect("test live parent");
        mark(&mut tree, a, ResourceKind::Dir);
        let b = tree.ensure_child(a, "b.rs", ResourceRole::User).expect("test live parent");
        mark(&mut tree, b, ResourceKind::File);
        assert!(covers(&profile, a, &tree, &mut ScanPath::default()));
        assert!(!covers(&profile, b, &tree, &mut ScanPath::default()));
    }

    #[test]
    fn max_depth_caps_descent() {
        let mut tree = Tree::new();
        let (root, profile) =
            anchor(&mut tree, "root", SubtreeScan::builder().max_depth(NonZeroU32::new(2)));
        let a = tree.ensure_child(root, "a", ResourceRole::User).expect("test live parent");
        let b = tree.ensure_child(a, "b", ResourceRole::User).expect("test live parent");
        let c = tree.ensure_child(b, "c", ResourceRole::User).expect("test live parent");
        for resource in [a, b, c] {
            mark(&mut tree, resource, ResourceKind::Dir);
        }
        assert!(covers(&profile, a, &tree, &mut ScanPath::default())); // depth 1
        assert!(covers(&profile, b, &tree, &mut ScanPath::default())); // depth 2
        assert!(!covers(&profile, c, &tree, &mut ScanPath::default())); // depth 3 > max
    }

    #[test]
    fn exclude_segment_pattern_drops_at_depth_one() {
        // "target" excludes the `target` directory at depth 1.
        let mut tree = Tree::new();
        let (root, profile) =
            anchor(&mut tree, "root", SubtreeScan::builder().exclude(glob("target")));
        let target =
            tree.ensure_child(root, "target", ResourceRole::User).expect("test live parent");
        mark(&mut tree, target, ResourceKind::Dir);
        let other = tree.ensure_child(root, "src", ResourceRole::User).expect("test live parent");
        mark(&mut tree, other, ResourceKind::Dir);
        assert!(!covers(&profile, target, &tree, &mut ScanPath::default()));
        assert!(covers(&profile, other, &tree, &mut ScanPath::default()));
    }

    #[test]
    fn exclude_recursive_pattern_drops_at_depth_two() {
        // "target/**" excludes target/foo at depth 2.
        let mut tree = Tree::new();
        let (root, profile) =
            anchor(&mut tree, "root", SubtreeScan::builder().exclude(glob("target/**")));
        let target =
            tree.ensure_child(root, "target", ResourceRole::User).expect("test live parent");
        mark(&mut tree, target, ResourceKind::Dir);
        let foo = tree.ensure_child(target, "foo", ResourceRole::User).expect("test live parent");
        mark(&mut tree, foo, ResourceKind::Dir);
        assert!(!covers(&profile, foo, &tree, &mut ScanPath::default()));
    }

    #[test]
    fn pattern_matches_file_extension() {
        let mut tree = Tree::new();
        let (root, profile) =
            anchor(&mut tree, "root", SubtreeScan::builder().pattern(glob("*.rs")));
        let lib_rs =
            tree.ensure_child(root, "lib.rs", ResourceRole::User).expect("test live parent");
        mark(&mut tree, lib_rs, ResourceKind::File);
        let lib_c = tree.ensure_child(root, "lib.c", ResourceRole::User).expect("test live parent");
        mark(&mut tree, lib_c, ResourceKind::File);
        assert!(covers(&profile, lib_rs, &tree, &mut ScanPath::default()));
        assert!(!covers(&profile, lib_c, &tree, &mut ScanPath::default()));
    }

    #[test]
    fn pattern_bypasses_directories() {
        // dirs are always covered (we descend through them) regardless of the file pattern.
        let mut tree = Tree::new();
        let (root, profile) =
            anchor(&mut tree, "root", SubtreeScan::builder().pattern(glob("*.rs")));
        let src = tree.ensure_child(root, "src", ResourceRole::User).expect("test live parent");
        mark(&mut tree, src, ResourceKind::Dir);
        assert!(covers(&profile, src, &tree, &mut ScanPath::default()));
    }

    #[test]
    fn pattern_matches_full_relative_path_for_files() {
        let mut tree = Tree::new();
        let (root, profile) =
            anchor(&mut tree, "root", SubtreeScan::builder().pattern(glob("src/**/*.rs")));
        let src = tree.ensure_child(root, "src", ResourceRole::User).expect("test live parent");
        mark(&mut tree, src, ResourceKind::Dir);
        let lib = tree.ensure_child(src, "lib.rs", ResourceRole::User).expect("test live parent");
        mark(&mut tree, lib, ResourceKind::File);
        let other_src =
            tree.ensure_child(root, "other.rs", ResourceRole::User).expect("test live parent");
        mark(&mut tree, other_src, ResourceKind::File);
        assert!(covers(&profile, lib, &tree, &mut ScanPath::default()));
        // `other.rs` lives directly under root and doesn't match `src/**/*.rs`.
        assert!(!covers(&profile, other_src, &tree, &mut ScanPath::default()));
    }

    #[test]
    fn stale_resource_id_returns_false() {
        let mut tree = Tree::new();
        let (_root, profile) = anchor(&mut tree, "root", SubtreeScan::builder());
        // Build a Resource then drop it via reap so the id is stale.
        let temp = tree
            .ensure_child(profile.resource(), "ghost", ResourceRole::User)
            .expect("test live parent");
        mark(&mut tree, temp, ResourceKind::Dir);
        // Need to drop everything that anchors `temp`. `temp` has no children and no profiles
        // attached, role User — so try_reap should succeed.
        assert!(tree.try_reap(temp));
        assert!(tree.get(temp).is_none());
        assert!(!covers(&profile, temp, &tree, &mut ScanPath::default()));
    }

    #[test]
    fn exclude_short_circuits_descendants() {
        // Excluding `a` also rejects `a/b`, since the cumulative path matches at depth 1 already (a
        // Path's glob matcher is checked progressively).
        let mut tree = Tree::new();
        let (root, profile) = anchor(&mut tree, "root", SubtreeScan::builder().exclude(glob("a")));
        let a = tree.ensure_child(root, "a", ResourceRole::User).expect("test live parent");
        mark(&mut tree, a, ResourceKind::Dir);
        let b = tree.ensure_child(a, "b.rs", ResourceRole::User).expect("test live parent");
        mark(&mut tree, b, ResourceKind::File);
        assert!(!covers(&profile, a, &tree, &mut ScanPath::default()));
        assert!(!covers(&profile, b, &tree, &mut ScanPath::default()));
    }

    #[test]
    fn star_pattern_descends_through_directories() {
        // globset's `*` does NOT respect `/` — `*.rs` is "any path ending in `.rs`," not
        // basename-only. Pin the semantic so a future glob-engine swap surfaces the deviation as a
        // test failure rather than a silent change in user-visible coverage.
        let mut tree = Tree::new();
        let (root, profile) =
            anchor(&mut tree, "root", SubtreeScan::builder().pattern(glob("*.rs")));
        // Top-level .rs file matches.
        let lib = tree.ensure_child(root, "lib.rs", ResourceRole::User).expect("test live parent");
        mark(&mut tree, lib, ResourceKind::File);
        // Deep .rs file also matches — `*` is path-blind.
        let src = tree.ensure_child(root, "src", ResourceRole::User).expect("test live parent");
        mark(&mut tree, src, ResourceKind::Dir);
        let deep = tree.ensure_child(src, "deep.rs", ResourceRole::User).expect("test live parent");
        mark(&mut tree, deep, ResourceKind::File);
        let deeper_dir =
            tree.ensure_child(src, "foo", ResourceRole::User).expect("test live parent");
        mark(&mut tree, deeper_dir, ResourceKind::Dir);
        let deepest = tree
            .ensure_child(deeper_dir, "deeper.rs", ResourceRole::User)
            .expect("test live parent");
        mark(&mut tree, deepest, ResourceKind::File);
        assert!(covers(&profile, lib, &tree, &mut ScanPath::default()));
        assert!(covers(&profile, deep, &tree, &mut ScanPath::default()));
        assert!(covers(&profile, deepest, &tree, &mut ScanPath::default()));
    }

    #[test]
    fn pattern_applies_to_unprobed_kind_targets() {
        // An FsEvent on a descendant whose kind hasn't been classified yet (Resource::kind() == None)
        // must still be filtered by the user's pattern: `kind_or_file()` reads an unprobed slot as
        // File-shape.
        let mut tree = Tree::new();
        let (root, profile) =
            anchor(&mut tree, "root", SubtreeScan::builder().pattern(glob("*.rs")));
        let unprobed =
            tree.ensure_child(root, "lib.c", ResourceRole::User).expect("test live parent");
        // Deliberately do NOT call `mark` — kind stays at the default `ResourceKind::Unknown`
        // placeholder.
        assert!(tree.get(unprobed).unwrap().kind().is_none());
        // Pattern is `*.rs`; lib.c does not match. Unprobed must still be filtered out.
        assert!(!covers(&profile, unprobed, &tree, &mut ScanPath::default()));
    }

    #[test]
    fn double_star_exclude_does_not_match_directory_itself() {
        // `target/**` matches `target/foo` but not `target` literally. The directory itself remains
        // covered; only its contents are excluded. Surprises users coming from gitignore (where
        // `target/` excludes the directory and contents); pinned here so the contrast is explicit.
        let mut tree = Tree::new();
        let (root, profile) =
            anchor(&mut tree, "root", SubtreeScan::builder().exclude(glob("target/**")));
        let target =
            tree.ensure_child(root, "target", ResourceRole::User).expect("test live parent");
        mark(&mut tree, target, ResourceKind::Dir);
        let inside =
            tree.ensure_child(target, "foo", ResourceRole::User).expect("test live parent");
        mark(&mut tree, inside, ResourceKind::Dir);
        assert!(
            covers(&profile, target, &tree, &mut ScanPath::default()),
            "`target/**` does not match `target` literally — the directory \
             itself stays covered",
        );
        assert!(
            !covers(&profile, inside, &tree, &mut ScanPath::default()),
            "`target/foo` matches `target/**` — contents excluded",
        );
    }

    /// Load-bearing regression pin for the predicate unification. Pre-fix, `covers` reimplemented
    /// its own filter and missed the `hidden` gate — an FS event at a `.hidden` descendant drove
    /// the parent Profile's burst even when the walker had filtered the dirent out of the snapshot.
    /// Multi-Profile setups with mixed `hidden` settings ended up with spurious wake-ups + spurious
    /// watch contributions. After the migration both consumers share `ScanConfig::accepts`, so
    /// `hidden=false` rejects the segment at every depth.
    ///
    /// The basename test is per-segment by construction (the predicate is called at every prefix on
    /// the chain anchor → target). Both "hidden at depth 1" and "hidden at depth 2" are exercised
    /// here because they hit different short-circuit arms of the chain walker: a depth-1 hidden
    /// segment rejects at the first iteration; a depth-2 case proves the cumulative-path walk doesn't
    /// lose the gate when a non-hidden depth-1 segment precedes it.
    #[test]
    fn covers_rejects_hidden_segments_when_hidden_false() {
        let mut tree = Tree::new();
        let (root, profile) = anchor(&mut tree, "root", SubtreeScan::builder());
        let hidden_dir =
            tree.ensure_child(root, ".hidden", ResourceRole::User).expect("test live parent");
        mark(&mut tree, hidden_dir, ResourceKind::Dir);
        let inside_hidden =
            tree.ensure_child(hidden_dir, "leaf.rs", ResourceRole::User).expect("test live parent");
        mark(&mut tree, inside_hidden, ResourceKind::File);
        let sub = tree.ensure_child(root, "src", ResourceRole::User).expect("test live parent");
        mark(&mut tree, sub, ResourceKind::Dir);
        let hidden_under_sub =
            tree.ensure_child(sub, ".secret", ResourceRole::User).expect("test live parent");
        mark(&mut tree, hidden_under_sub, ResourceKind::Dir);

        assert!(
            !covers(&profile, hidden_dir, &tree, &mut ScanPath::default()),
            "depth-1 hidden segment must be rejected"
        );
        assert!(
            !covers(&profile, inside_hidden, &tree, &mut ScanPath::default()),
            "descendant of a hidden segment is also out of scope"
        );
        assert!(
            covers(&profile, sub, &tree, &mut ScanPath::default()),
            "sanity: a non-hidden sibling stays covered"
        );
        assert!(
            !covers(&profile, hidden_under_sub, &tree, &mut ScanPath::default()),
            "depth-2 hidden segment must be rejected — the per-segment \
             basename test reaches every prefix"
        );
    }

    // ===== classify (CoverageClass) =====
    //
    // The three-way proof-object refinement consumed by event routing, watch installation, and the
    // pre-fire clamp. These pin the classification's load-bearing distinctions: Boundary is Dir-only
    // (a covered Leaf at the same depth is Interior — its `leaf_hash` is in the proof object), the
    // anchor is Interior unconditionally, and the unprobed File-shape collapse lands on Interior.
    // The admission walk itself (pattern / exclude / hidden / depth arms) is pinned by the `covers`
    // grid above — `covers` is `classify != Outside`, so those tests already exercise the shared
    // body.

    #[test]
    fn classify_recursive_false_forks_boundary_dir_from_interior_leaf_at_depth_one() {
        let mut tree = Tree::new();
        let (root, profile) =
            anchor(&mut tree, "root", SubtreeScan::builder().max_depth(NonZeroU32::new(1)));
        let dir = tree.ensure_child(root, "sub", ResourceRole::User).expect("test live parent");
        mark(&mut tree, dir, ResourceKind::Dir);
        let file = tree.ensure_child(root, "f.rs", ResourceRole::User).expect("test live parent");
        mark(&mut tree, file, ResourceKind::File);
        let deep = tree.ensure_child(dir, "deep", ResourceRole::User).expect("test live parent");
        mark(&mut tree, deep, ResourceKind::Dir);

        let mut scratch = ScanPath::default();
        assert_eq!(
            classify(&profile, dir, &tree, &mut scratch),
            CoverageClass::Boundary,
            "covered depth-1 Dir under recursive=false is not descended into",
        );
        assert_eq!(
            classify(&profile, file, &tree, &mut scratch),
            CoverageClass::Interior,
            "a covered Leaf at the same depth is Interior — leaf_hash is in the proof object",
        );
        assert_eq!(
            classify(&profile, deep, &tree, &mut scratch),
            CoverageClass::Outside,
            "the boundary's interior is Outside, not Boundary",
        );
    }

    #[test]
    fn classify_max_depth_rim_dir_is_boundary_interior_above() {
        let mut tree = Tree::new();
        let (root, profile) =
            anchor(&mut tree, "root", SubtreeScan::builder().max_depth(NonZeroU32::new(2)));
        let d1 = tree.ensure_child(root, "d1", ResourceRole::User).expect("test live parent");
        let d2 = tree.ensure_child(d1, "d2", ResourceRole::User).expect("test live parent");
        for resource in [d1, d2] {
            mark(&mut tree, resource, ResourceKind::Dir);
        }
        let f2 = tree.ensure_child(d1, "f.rs", ResourceRole::User).expect("test live parent");
        mark(&mut tree, f2, ResourceKind::File);

        let mut scratch = ScanPath::default();
        assert_eq!(
            classify(&profile, d1, &tree, &mut scratch),
            CoverageClass::Interior,
            "depth 1 < max_depth: the shape descends into it",
        );
        assert_eq!(
            classify(&profile, d2, &tree, &mut scratch),
            CoverageClass::Boundary,
            "the max_depth rim Dir is admitted but not descended into",
        );
        assert_eq!(
            classify(&profile, f2, &tree, &mut scratch),
            CoverageClass::Interior,
            "a File on the rim depth is Interior",
        );
    }

    #[test]
    fn classify_anchor_is_interior_unconditionally() {
        // recursive=false would make any non-anchor Dir at this position a Boundary; depth 0 bypasses
        // the recursion edge entirely. Same for a File anchor.
        let mut tree = Tree::new();
        let (root, profile) =
            anchor(&mut tree, "root", SubtreeScan::builder().max_depth(NonZeroU32::new(1)));
        assert_eq!(
            classify(&profile, root, &tree, &mut ScanPath::default()),
            CoverageClass::Interior
        );
        let file = tree.ensure_root("log.txt", ResourceRole::User);
        mark(&mut tree, file, ResourceKind::File);
        let file_profile =
            profile_at(file, SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build());
        assert_eq!(
            classify(&file_profile, file, &tree, &mut ScanPath::default()),
            CoverageClass::Interior
        );
    }

    #[test]
    fn covering_profiles_collapses_unprobed_slot_to_interior() {
        // The routing surface reads the slot live (`kind_or_file`): an unprobed slot (kind None)
        // collapses to File-shape, so a slot that *would* be Boundary if it turned out to be a Dir
        // routes as Interior — deliberately conservative toward driving; the probe and the target
        // clamp sort out what the slot really is.
        let mut tree = Tree::new();
        let mut profiles = ProfileMap::new();
        let root = tree.ensure_root("root", ResourceRole::User);
        mark(&mut tree, root, ResourceKind::Dir);
        let profile = profiles.attach(
            &mut tree,
            profile_at(root, SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build()),
        );
        let unprobed =
            tree.ensure_child(root, "sub", ResourceRole::User).expect("test live parent");
        assert!(tree.get(unprobed).unwrap().kind().is_none());
        let got = covering_profiles(&tree, &profiles, unprobed, &mut ScanPath::default());
        assert_eq!(got.as_slice(), &[(profile, CoverageClass::Interior)]);
    }

    // ===== positional covers (MatchChain) =====
    //
    // `covers` reuses its chain walk unchanged — the positional shape only swaps the per-prefix
    // predicate. These pin the covers-specific compositions (cumulative-`rel` depth feeding
    // `matches_at`; the final prefix's `kind_or_file` collapse meeting the kinded chain rule); the
    // predicate arms themselves are the `scan` grid's.

    use specter_core::PatternSpec;
    use std::sync::Arc;

    /// Anchor a Profile whose scan shape is the positional chain parsed from `pattern`. The anchor
    /// segment is the pattern's literal-prefix tail by convention; `covers` itself never re-derives
    /// that correspondence (it measures depths from `profile.resource`).
    fn anchor_chain(tree: &mut Tree, segment: &str, pattern: &str) -> (ResourceId, Profile) {
        let resource = tree.ensure_root(segment, ResourceRole::User);
        mark(tree, resource, ResourceKind::Dir);
        let pattern = Arc::new(PatternSpec::parse(pattern).expect("test pattern parses"));
        (resource, Profile::new(resource, ProfileIdentity::discovery(pattern), None))
    }

    fn child(tree: &mut Tree, parent: ResourceId, segment: &str, kind: ResourceKind) -> ResourceId {
        let resource =
            tree.ensure_child(parent, segment, ResourceRole::User).expect("test live parent");
        mark(tree, resource, kind);
        resource
    }

    #[test]
    fn match_chain_covers_chain_prefixes_and_stops_below_terminus() {
        // `/srv/*/data/*/log`, anchored at `srv` (terminus depth 4). Every matching chain prefix is
        // covered; the slot below the terminus is not — discovery never covers below a terminus, so
        // a minted Profile owns that subtree without overlap; and a non-matching sibling rejects at
        // its position.
        let mut tree = Tree::new();
        let (root, profile) = anchor_chain(&mut tree, "srv", "/srv/*/data/*/log");
        let app1 = child(&mut tree, root, "app1", ResourceKind::Dir);
        let data = child(&mut tree, app1, "data", ResourceKind::Dir);
        let box1 = child(&mut tree, data, "box1", ResourceKind::Dir);
        let log = child(&mut tree, box1, "log", ResourceKind::Dir);
        let below = child(&mut tree, log, "below", ResourceKind::Dir);
        let etc = child(&mut tree, app1, "etc", ResourceKind::Dir);

        let mut scratch = ScanPath::default();
        assert!(covers(&profile, app1, &tree, &mut scratch));
        assert!(covers(&profile, data, &tree, &mut scratch));
        assert!(covers(&profile, box1, &tree, &mut scratch));
        assert!(covers(&profile, log, &tree, &mut scratch), "a Dir terminus is covered");
        assert!(
            !covers(&profile, below, &tree, &mut scratch),
            "discovery never covers below a terminus",
        );
        assert!(
            !covers(&profile, etc, &tree, &mut scratch),
            "a non-matching segment rejects at its chain position",
        );
    }

    #[test]
    fn classify_match_chain_terminus_dir_boundary_mid_chain_interior_file_terminus_interior() {
        // The discovery shape's proof object is the match set: mid-chain Dirs are walked through
        // (Interior); a Dir terminus is matched-but-unexplored (Boundary — only its membership in
        // the parent's enumeration folds); a File terminus is its own proof object (Interior).
        let mut tree = Tree::new();
        let (root, profile) = anchor_chain(&mut tree, "srv", "/srv/*/log");
        let mid = child(&mut tree, root, "app1", ResourceKind::Dir);
        let dir_terminus = child(&mut tree, mid, "log", ResourceKind::Dir);
        let mut scratch = ScanPath::default();
        assert_eq!(classify(&profile, mid, &tree, &mut scratch), CoverageClass::Interior);
        assert_eq!(classify(&profile, dir_terminus, &tree, &mut scratch), CoverageClass::Boundary);

        let (root2, glob_profile) = anchor_chain(&mut tree, "srv2", "/srv2/*/*.log");
        let mid2 = child(&mut tree, root2, "app", ResourceKind::Dir);
        let file_terminus = child(&mut tree, mid2, "x.log", ResourceKind::File);
        assert_eq!(
            classify(&glob_profile, file_terminus, &tree, &mut scratch),
            CoverageClass::Interior,
        );
    }

    #[test]
    fn match_chain_covers_file_terminus_via_glob() {
        // `/srv/*/*.log` — a Glob terminus admitting File targets at depth 2; the terminus pattern
        // still discriminates.
        let mut tree = Tree::new();
        let (root, profile) = anchor_chain(&mut tree, "srv", "/srv/*/*.log");
        let app1 = child(&mut tree, root, "app1", ResourceKind::Dir);
        let log = child(&mut tree, app1, "x.log", ResourceKind::File);
        let txt = child(&mut tree, app1, "x.txt", ResourceKind::File);
        let mut scratch = ScanPath::default();
        assert!(covers(&profile, log, &tree, &mut scratch));
        assert!(!covers(&profile, txt, &tree, &mut scratch));
    }

    #[test]
    fn match_chain_rejects_mid_chain_non_dir_and_unclassified_slots() {
        // Mid-chain positions name directories the chain descends through. A File target there is
        // out of scope — and so is an *unclassified* slot: `covers` collapses Unknown to File-shape
        // (`kind_or_file`), which composes with the kinded chain rule. The walker can never pin this
        // case (it always knows the kind post-`lstat`); only `covers` sees unprobed slots.
        let mut tree = Tree::new();
        let (root, profile) = anchor_chain(&mut tree, "srv", "/srv/*/log");
        let as_file = child(&mut tree, root, "app1", ResourceKind::File);
        let unclassified =
            tree.ensure_child(root, "app2", ResourceRole::User).expect("test live parent");
        assert!(tree.get(unclassified).unwrap().kind().is_none());
        let as_dir = child(&mut tree, root, "app3", ResourceKind::Dir);

        let mut scratch = ScanPath::default();
        assert!(
            !covers(&profile, as_file, &tree, &mut scratch),
            "a mid-chain File is out of scope",
        );
        assert!(
            !covers(&profile, unclassified, &tree, &mut scratch),
            "an unprobed slot collapses to File-shape and rejects mid-chain",
        );
        assert!(
            covers(&profile, as_dir, &tree, &mut scratch),
            "control: a classified Dir at the same position is covered",
        );
    }

    // ===== nearest_covering_ancestor =====
    //
    // Resolution tests for the `covers` derivation. Walks Resource ancestors of a child Profile's
    // anchor; at each ancestor, picks the smallest covering [`ProfileId`].

    fn cfg_recursive() -> SubtreeScan {
        SubtreeScan::builder().build()
    }

    fn mark_dir(tree: &mut Tree, resource: ResourceId) {
        tree.set_kind(resource, ResourceKind::Dir);
    }

    #[test]
    fn nearest_covering_ancestor_returns_none_for_orphan_profile() {
        let mut tree = Tree::new();
        let mut profiles = ProfileMap::new();
        let resource = tree.ensure_root("root", ResourceRole::User);
        mark_dir(&mut tree, resource);
        let profile = profiles.attach(&mut tree, profile_at(resource, cfg_recursive()));
        assert!(
            nearest_covering_ancestor(&tree, &profiles, profile, &mut ScanPath::default())
                .is_none()
        );
    }

    #[test]
    fn nearest_covering_ancestor_walks_up_to_first_covering_ancestor() {
        let mut tree = Tree::new();
        let mut profiles = ProfileMap::new();
        let root = tree.ensure_root("root", ResourceRole::User);
        let a = tree.ensure_child(root, "a", ResourceRole::User).expect("test live parent");
        let b = tree.ensure_child(a, "b", ResourceRole::User).expect("test live parent");
        for resource in [root, a, b] {
            mark_dir(&mut tree, resource);
        }
        let root_profile = profiles.attach(&mut tree, profile_at(root, cfg_recursive()));
        let profile_a = profiles.attach(&mut tree, profile_at(a, cfg_recursive()));
        let profile_b = profiles.attach(&mut tree, profile_at(b, cfg_recursive()));

        assert_eq!(
            nearest_covering_ancestor(&tree, &profiles, profile_b, &mut ScanPath::default()),
            Some(profile_a)
        );
        assert_eq!(
            nearest_covering_ancestor(&tree, &profiles, profile_a, &mut ScanPath::default()),
            Some(root_profile)
        );
        assert_eq!(
            nearest_covering_ancestor(&tree, &profiles, root_profile, &mut ScanPath::default()),
            None
        );
    }

    #[test]
    fn nearest_covering_ancestor_skips_non_covering_ancestor() {
        // root has Profile p_root with recursive=false → does not cover deep descendants. The deeper
        // Profile's resolution must walk past p_root and return None (no further covering ancestor).
        let mut tree = Tree::new();
        let mut profiles = ProfileMap::new();
        let root = tree.ensure_root("root", ResourceRole::User);
        let a = tree.ensure_child(root, "a", ResourceRole::User).expect("test live parent");
        let b = tree.ensure_child(a, "b", ResourceRole::User).expect("test live parent");
        for resource in [root, a, b] {
            mark_dir(&mut tree, resource);
        }
        let _root_profile = profiles.attach(
            &mut tree,
            profile_at(root, SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build()),
        );
        let profile_b = profiles.attach(&mut tree, profile_at(b, cfg_recursive()));
        assert_eq!(
            nearest_covering_ancestor(&tree, &profiles, profile_b, &mut ScanPath::default()),
            None
        );
    }

    #[test]
    fn nearest_covering_ancestor_excludes_self() {
        // Two co-located Profiles at the anchor; resolution for one must not return itself.
        let mut tree = Tree::new();
        let mut profiles = ProfileMap::new();
        let resource = tree.ensure_root("root", ResourceRole::User);
        mark_dir(&mut tree, resource);
        let profile_a = profiles
            .attach(&mut tree, profile_with(resource, cfg_recursive(), Duration::from_secs(6)));
        let profile_b = profiles
            .attach(&mut tree, profile_with(resource, cfg_recursive(), Duration::from_secs(12)));
        // Both at root; root has no Profile ancestor; resolution walks ancestors of root.resource
        // (none — root is a Tree root).
        assert!(
            nearest_covering_ancestor(&tree, &profiles, profile_a, &mut ScanPath::default())
                .is_none()
        );
        assert!(
            nearest_covering_ancestor(&tree, &profiles, profile_b, &mut ScanPath::default())
                .is_none()
        );
    }

    #[test]
    fn nearest_covering_ancestor_ties_by_smallest_profile_id() {
        // Two co-located covering Profiles at the same ancestor Resource. Resolution for a deeper
        // Profile picks the smaller ProfileId.
        let mut tree = Tree::new();
        let mut profiles = ProfileMap::new();
        let root = tree.ensure_root("root", ResourceRole::User);
        let leaf = tree.ensure_child(root, "leaf", ResourceRole::User).expect("test live parent");
        mark_dir(&mut tree, root);
        mark_dir(&mut tree, leaf);
        // Two distinct Profiles at root, distinct config_hashes via differing max_settle (makes them
        // separate Profiles).
        let root_profile_a =
            profiles.attach(&mut tree, profile_with(root, cfg_recursive(), Duration::from_secs(6)));
        let root_profile_b = profiles
            .attach(&mut tree, profile_with(root, cfg_recursive(), Duration::from_secs(12)));
        let leaf_profile = profiles.attach(&mut tree, profile_at(leaf, cfg_recursive()));

        let smaller = std::cmp::min(root_profile_a, root_profile_b);
        assert_eq!(
            nearest_covering_ancestor(&tree, &profiles, leaf_profile, &mut ScanPath::default()),
            Some(smaller),
        );
    }

    #[test]
    fn nearest_covering_ancestor_skips_resource_ancestor_lacking_profile() {
        // root(profiled, recursive) → a(NO profile) → b(profiled). The walk from `b` skips the
        // Profile-less Resource `a` and resolves to `root_profile` two Resource-hops up. (Migrated
        // from the former external `integration::covers_drives_nearest_covering_ancestor` flavor-2
        // — `nearest_covering_ancestor` is now engine-internal, so the coverage homes inline beside
        // the function it exercises.)
        let mut tree = Tree::new();
        let mut profiles = ProfileMap::new();
        let root = tree.ensure_root("root", ResourceRole::User);
        let a = tree.ensure_child(root, "a", ResourceRole::User).expect("test live parent");
        let b = tree.ensure_child(a, "b", ResourceRole::User).expect("test live parent");
        for resource in [root, a, b] {
            mark_dir(&mut tree, resource);
        }
        let root_profile = profiles.attach(&mut tree, profile_at(root, cfg_recursive()));
        // `a` deliberately carries no Profile.
        let profile_b = profiles.attach(&mut tree, profile_at(b, cfg_recursive()));
        assert_eq!(
            nearest_covering_ancestor(&tree, &profiles, profile_b, &mut ScanPath::default()),
            Some(root_profile),
            "Profile-less Resource ancestor is skipped; walk continues",
        );
        assert_eq!(
            nearest_covering_ancestor(&tree, &profiles, root_profile, &mut ScanPath::default()),
            None
        );
    }

    // ===== holding_descendants =====
    //
    // A derived, never-cached query: "which strict-descendant Profiles that hold their covering
    // ancestors have this one on their transitive nearest-covering-ancestor chain?" Units pin the
    // load-bearing distinctions: transitive chain ≠ subtree+direct-`covers`, strict (co-anchor
    // excluded), a cold burst never holds, each holder yielded, and chain determinism.

    use specter_core::{
        ActiveBurst, BurstFinish, EntryNotes, PathScope, PreFireBurst, ProfileState, TimerId,
        WindowOpening, WindowTrigger,
    };

    /// A Profile at `resource` with `builder`'s config, left `Idle`.
    fn attach_idle(
        tree: &mut Tree, profiles: &mut ProfileMap, resource: ResourceId,
        builder: SubtreeScanBuilder,
    ) -> ProfileId {
        profiles.attach(tree, profile_at(resource, builder.build()))
    }

    /// What an event asks of a burst: quiet, from now.
    fn asked() -> WindowOpening {
        WindowOpening { at: Instant::now(), by: WindowTrigger::Event, path: None }
    }

    /// A Profile at `resource` driven into a pre-fire burst `opened` by what asked it for quiet, if
    /// anything did. Phase is `Batching` — the lightest `Active` state (no `ProbeSlot`, so no
    /// correlation plumbing and no armed-slot Drop tripwire at test teardown); the synthetic timer
    /// ids are never inspected (these Profiles are never stepped).
    fn attach_active(
        tree: &mut Tree, profiles: &mut ProfileMap, resource: ResourceId,
        builder: SubtreeScanBuilder, opened: Option<WindowOpening>,
    ) -> ProfileId {
        let mut p = profile_at(resource, builder.build());
        p.transition_state(ProfileState::Active(
            ActiveBurst::PreFire(Box::new(PreFireBurst::new(
                TimerId::from(1),
                EntryNotes::default(),
                PathScope::default(),
                opened,
                Instant::now(),
                false,
                Duration::ZERO,
                |_| TimerId::from(2),
            ))),
            BurstFinish::ReturnToIdle,
        ));
        profiles.attach(tree, p)
    }

    #[test]
    fn has_holding_descendant_follows_transitive_chain_not_subtree() {
        // a(recursive, max_depth=1) → mid(recursive, unbounded) → deep(holding). `a` does NOT
        // directly cover `deep` (depth 2 > max_depth 1), but `deep`'s nearest-covering-ancestor chain
        // is deep → p_mid → p_a, so the predicate is true *via the intermediate broader Profile*.
        // Pins: the query is the transitive chain, not the raw subtree filtered by a single direct
        // `covers(a, ·)` test.
        let mut tree = Tree::new();
        let mut profiles = ProfileMap::new();
        let a = tree.ensure_root("a", ResourceRole::User);
        let mid = tree.ensure_child(a, "mid", ResourceRole::User).expect("test live parent");
        let deep = tree.ensure_child(mid, "deep", ResourceRole::User).expect("test live parent");
        for resource in [a, mid, deep] {
            mark_dir(&mut tree, resource);
        }
        let profile_a = attach_idle(
            &mut tree,
            &mut profiles,
            a,
            SubtreeScan::builder().max_depth(NonZeroU32::new(1)),
        );
        let _ = attach_idle(&mut tree, &mut profiles, mid, SubtreeScan::builder());
        let _ =
            attach_active(&mut tree, &mut profiles, deep, SubtreeScan::builder(), Some(asked()));

        assert!(
            !covers(profiles.get(profile_a).unwrap(), deep, &tree, &mut ScanPath::default()),
            "premise: `a` does not directly cover `deep` (depth 2 > max_depth 1)",
        );
        assert!(
            has_holding_descendant(&tree, &profiles, profile_a, &mut ScanPath::default()),
            "true via the transitive chain deep → p_mid → p_a",
        );
        // Sanity: with the deep Profile Idle the predicate is false.
        let mut profiles_idle = ProfileMap::new();
        let mut tree2 = Tree::new();
        let a2 = tree2.ensure_root("a", ResourceRole::User);
        let mid2 = tree2.ensure_child(a2, "mid", ResourceRole::User).expect("test live parent");
        let deep2 = tree2.ensure_child(mid2, "deep", ResourceRole::User).expect("test live parent");
        for resource in [a2, mid2, deep2] {
            mark_dir(&mut tree2, resource);
        }
        let profile_a2 = attach_idle(
            &mut tree2,
            &mut profiles_idle,
            a2,
            SubtreeScan::builder().max_depth(NonZeroU32::new(1)),
        );
        let _ = attach_idle(&mut tree2, &mut profiles_idle, mid2, SubtreeScan::builder());
        let _ = attach_idle(&mut tree2, &mut profiles_idle, deep2, SubtreeScan::builder());
        assert!(!has_holding_descendant(
            &tree2,
            &profiles_idle,
            profile_a2,
            &mut ScanPath::default()
        ));
    }

    #[test]
    fn has_holding_descendant_excludes_co_anchor_profile() {
        // Two Profiles co-located at the ancestor's own Resource. The strict-subtree DFS starts at
        // `root`'s *children*, so a co-anchor Profile whose burst holds does NOT make the predicate
        // true for its sibling — matching the old refcount never self-counting.
        let mut tree = Tree::new();
        let mut profiles = ProfileMap::new();
        let root = tree.ensure_root("root", ResourceRole::User);
        mark_dir(&mut tree, root);
        let profile_a = attach_idle(&mut tree, &mut profiles, root, SubtreeScan::builder());
        // A second, distinct Profile co-located at the same Resource: differing `recursive` ⇒
        // differing config_hash (two Profiles sharing a slot must differ in identity). Its config
        // is irrelevant to the assertion — the exclusion is purely structural (the DFS starts at
        // `root`'s children).
        let _profile_x = attach_active(
            &mut tree,
            &mut profiles,
            root,
            SubtreeScan::builder().max_depth(NonZeroU32::new(1)),
            Some(asked()),
        );
        assert!(
            !has_holding_descendant(&tree, &profiles, profile_a, &mut ScanPath::default()),
            "a co-anchor Profile is not a strict descendant",
        );
    }

    #[test]
    fn holding_descendants_yields_each_holder_among_idle_siblings() {
        // root → {c1(Idle), c2(holding), c3(holding)}: each holder is yielded, the idle sibling not,
        // and a first suffices for the predicate.
        let mut tree = Tree::new();
        let mut profiles = ProfileMap::new();
        let root = tree.ensure_root("root", ResourceRole::User);
        let c1 = tree.ensure_child(root, "c1", ResourceRole::User).expect("test live parent");
        let c2 = tree.ensure_child(root, "c2", ResourceRole::User).expect("test live parent");
        let c3 = tree.ensure_child(root, "c3", ResourceRole::User).expect("test live parent");
        for resource in [root, c1, c2, c3] {
            mark_dir(&mut tree, resource);
        }
        let root_profile = attach_idle(&mut tree, &mut profiles, root, SubtreeScan::builder());
        let _ = attach_idle(&mut tree, &mut profiles, c1, SubtreeScan::builder());
        let profile_c2 =
            attach_active(&mut tree, &mut profiles, c2, SubtreeScan::builder(), Some(asked()));
        let profile_c3 =
            attach_active(&mut tree, &mut profiles, c3, SubtreeScan::builder(), Some(asked()));
        let holders: Vec<ProfileId> =
            holding_descendants(&tree, &profiles, root_profile, ScanPath::default()).collect();
        assert_eq!(holders, [profile_c2, profile_c3], "in the map's order");
        assert!(has_holding_descendant(&tree, &profiles, root_profile, &mut ScanPath::default()));
    }

    #[test]
    fn has_holding_descendant_false_for_a_cold_descendant() {
        // A descendant's burst that nothing asked for quiet holds no ancestor; the same burst asked
        // for quiet does.
        let topo = |opened: Option<WindowOpening>| {
            let mut tree = Tree::new();
            let mut profiles = ProfileMap::new();
            let root = tree.ensure_root("root", ResourceRole::User);
            let c = tree.ensure_child(root, "c", ResourceRole::User).expect("test live parent");
            mark_dir(&mut tree, root);
            mark_dir(&mut tree, c);
            let root_profile = attach_idle(&mut tree, &mut profiles, root, SubtreeScan::builder());
            let _ = attach_active(&mut tree, &mut profiles, c, SubtreeScan::builder(), opened);
            has_holding_descendant(&tree, &profiles, root_profile, &mut ScanPath::default())
        };
        assert!(!topo(None), "a cold descendant holds no one");
        assert!(topo(Some(asked())), "the same descendant asked for quiet holds its ancestor");
    }

    #[test]
    fn has_holding_descendant_chain_uses_min_profile_id_tie_break() {
        // a(recursive) → mid → deep(holding), with two co-located covering Profiles at `mid`.
        // `chain_reaches` climbs `nearest_covering_ancestor`, whose co-anchor tie-break is the
        // smallest ProfileId — deterministically resolving `deep`'s first hop and still reaching
        // `profile_a`.
        let mut tree = Tree::new();
        let mut profiles = ProfileMap::new();
        let a = tree.ensure_root("a", ResourceRole::User);
        let mid = tree.ensure_child(a, "mid", ResourceRole::User).expect("test live parent");
        let deep = tree.ensure_child(mid, "deep", ResourceRole::User).expect("test live parent");
        for resource in [a, mid, deep] {
            mark_dir(&mut tree, resource);
        }
        let profile_a = attach_idle(&mut tree, &mut profiles, a, SubtreeScan::builder());
        // Two distinct co-located Profiles at `mid`: differing `recursive` ⇒ differing config_hash
        // ⇒ separate ProfileIds. Both still cover `deep` (it is their depth-1 child, which a
        // non-recursive Profile also covers), so the chain hop is a real smallest-covering-id
        // tie-break, not a fallback to the only covering one.
        let mid_profile_1 = attach_idle(&mut tree, &mut profiles, mid, SubtreeScan::builder());
        let mid_profile_2 = attach_idle(
            &mut tree,
            &mut profiles,
            mid,
            SubtreeScan::builder().max_depth(NonZeroU32::new(1)),
        );
        let deep_profile =
            attach_active(&mut tree, &mut profiles, deep, SubtreeScan::builder(), Some(asked()));
        // Both `mid` Profiles cover `deep` (it is their depth-1 child); the tie-break picks the
        // smaller id.
        let smaller = std::cmp::min(mid_profile_1, mid_profile_2);
        assert_eq!(
            nearest_covering_ancestor(&tree, &profiles, deep_profile, &mut ScanPath::default()),
            Some(smaller),
            "deep's first chain hop is the deterministic min-id co-anchor",
        );
        assert!(
            has_holding_descendant(&tree, &profiles, profile_a, &mut ScanPath::default()),
            "the chain still reaches `profile_a` through the resolved `mid` Profile",
        );
    }
}
