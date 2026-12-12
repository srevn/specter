//! The coverage relation, its proof-object refinement, and the reconfirm query derived from it.
//!
//! [`classify_chain`] folds the scope predicate over the names from an anchor down to a target —
//! [`specter_core::ScanConfig::accepts`] at each, the single source of the predicate, shared with
//! the walker — then refines an admitted directory by the shape's recursion edge
//! ([`specter_core::ScanConfig::descends_into`]) into [`CoverageClass`]. The class per-event routing
//! reads ([`covering_profiles`]) decides whether an `FsEvent` at a slot drives a Profile's burst.
//!
//! [`nearest_covering_ancestor`] reads a class as a cover, and [`holding_descendants`] (via
//! [`chain_reaches`]) is the pure query answering, fresh at each consult point, "which
//! strict-descendant Profiles that hold their covering ancestors still cover this one?" — whether
//! there is a first ([`has_holding_descendant`]) is the condition a `Draining` burst is released
//! on. Evaluating it as a query rather than maintaining it as a counter is what makes it robust to
//! mid-burst topology moves; the rationale lives on [`holding_descendants`].
//!
//! Two consults are hot, which is why every entry point threads a caller-owned [`ScanPath`] scratch
//! instead of allocating per call: per-event routing ([`covering_profiles`], once per delivered
//! `FsEvent`) and the per-fire Draining gate (`Engine::conclude` consults [`has_holding_descendant`]
//! on **every natural fire**, not only the rarer `finish_burst_to_idle` Draining sweep). Engine
//! callers pass `Engine.coverage_scratch`, but a watch's account, which holds the engine shared and
//! is not hot, a fresh one ([`crate::Watch::state`]); tests hold a local. The same economy drives
//! the walk shape: the upward-walking queries collect the target's segment chain once and classify
//! every candidate Profile against its suffix ([`classify_chain`]), rather than re-walking target →
//! anchor per candidate.

use smallvec::SmallVec;
use specter_core::{
    Profile, ProfileId, ProfileMap, ProfileState, Resource, ResourceId, ResourceKind, ScanConfig,
    ScanPath, Tree,
};
use std::borrow::BorrowMut;

/// Where a target sits relative to a Profile's **proof object** — the `(path, attribute)` cells that
/// actually fold into `dir_hash` / `leaf_hash` — not merely whether the scope predicate admits it.
///
/// - [`Self::Outside`] — some prefix on the anchor → target chain fails
///   [`specter_core::ScanConfig::accepts`]. The target contributes nothing to this Profile.
/// - [`Self::Boundary`] — admitted at every prefix, but the scan shape does not descend below it.
///   **Dir-only by construction**: a covered Dir at depth `d` with `descends_into(d)` false. The
///   walker records such a Dir as `DirChild::Uncovered(fs_id)`, so the proof object folds only its
///   *identity* where the parent enumerated it — member churn inside it is invisible to every
///   verdict. A Dir at the `max_depth` rim and every `MatchChain` terminus Dir land here.
/// - [`Self::Interior`] — the proof object observes the node's content: the anchor (depth 0, which
///   every shape descends into), every covered Leaf (`leaf_hash` folds where the parent enumerated
///   it — a leaf's interior *is* its content), and every covered Dir the shape descends into.
///
/// Neither the pre-fire target nor the watch a commit asks for reads this classification: both read
/// what the snapshot listed. The chain queries ([`nearest_covering_ancestor`] / [`chain_reaches`])
/// deliberately read any class but `Outside` as a cover: a minted Profile's anchor sits on the
/// discovery Profile's terminus slot — `Boundary` for the discovery Profile — and minted bursts gate
/// outer Profiles *through* the discovery Profile by resolving their chain across exactly that
/// boundary coverage. Lifting the classification into the chain queries would sever the gate.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum CoverageClass {
    Outside,
    Boundary,
    Interior,
}

/// Fold the admission predicate over one anchor → target segment chain, then refine the admitted
/// case by the recursion edge — the classification [`covering_profiles`] and
/// [`nearest_covering_ancestor`] share. The chain is **target-to-root order** (the natural order an
/// upward Tree walk collects; the fold iterates it reversed). The empty chain is the anchor itself:
/// the fold reads no name, and every shape descends into depth 0, so it is
/// [`CoverageClass::Interior`].
///
/// Intermediate prefixes test as [`ResourceKind::Dir`] (the Tree invariant: a non-Dir parent has no
/// children); the final prefix — the deepest segment, `segments[0]` — tests as `target_kind`.
///
/// Per-prefix evaluation through the same predicate the walker consumes is what makes
/// pattern/exclude/depth/hidden semantics co-evolve across the walker and coverage. Drift is
/// structurally impossible only because both also measure from the same origin: this builds each
/// prefix's `relative` from the anchor, and the walker measures every dirent from the anchor shipped
/// on `ProbeRequest::Subtree`'s `anchor_path` — same predicate body, same basis. A walker measuring
/// `relative` from a deeper recursion root would silently diverge here.
fn classify_chain(
    config: &ScanConfig, segments: &[&str], target_kind: ResourceKind, scratch: &mut ScanPath,
) -> CoverageClass {
    // One incremental build into the caller-owned `scratch` (capacity retained across calls;
    // `clear()` per call so the cross-call residue is never observable). An early `return` mid-walk
    // leaves `scratch` dirty; the next entry's `clear()` is the reset.
    scratch.clear();
    for (index, segment) in segments.iter().enumerate().rev() {
        scratch.push(segment);
        let kind = if index == 0 { target_kind } else { ResourceKind::Dir };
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

/// Resolve the nearest covering ancestor Profile of `child` — the **query core** of a `Draining`
/// burst's release.
///
/// Walks Resource ancestors of `child.resource`; at each ancestor Resource, picks the smallest
/// covering [`ProfileId`] for a deterministic tie-break. Returns `None` for root Profiles whose
/// ancestor chain holds no covering Profile.
///
/// "Nearest ancestor *Profile*, not Resource" is the easy mistake: a Resource ancestor with no
/// Profile is skipped; the walk continues to the next Resource ancestor.
///
/// **One upward pass.** The ascent collects the child-anchor-relative segment chain as it climbs,
/// so every candidate at a height-`h` ancestor classifies against the already-collected
/// `&segments[..h]` ([`classify_chain`]) instead of re-walking child → ancestor per candidate. The
/// consult sits under the per-fire Draining gate ([`chain_reaches`] re-enters this per chain hop),
/// where a per-candidate re-walk would be quadratic in depth on co-covered trees; `scratch` is
/// caller-threaded for the same reason (see the module doc).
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
    let anchor = profiles.get(child)?.resource();
    // The anchor's kind as routing reads a target's (`covering_profiles`).
    let target_kind = tree.get(anchor).map_or(ResourceKind::File, Resource::kind_or_file);
    let mut segments: SmallVec<[&str; 8]> = SmallVec::new();
    let mut current = anchor;
    loop {
        let parent = tree.parent(current)?;
        // A live slot always carries its segment; `None` means `current` went stale, which a `&Tree`
        // walk cannot produce — and nothing above could classify across the gap anyway.
        segments.push(tree.name(current)?);
        let nearest = tree
            .profiles(parent)
            .filter(|&id| id != child)
            .filter(|&id| {
                profiles.get(id).is_some_and(|profile| {
                    !matches!(
                        classify_chain(profile.config(), &segments, target_kind, scratch),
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

/// Walk `target` and its strict ancestors looking for Profiles whose class of `target` is not
/// `Outside`, pairing each with its [`CoverageClass`] — the per-Profile class feeds the routing
/// guard's proof-relevance fork (the same slot can be `Interior` for one Profile and `Boundary` for
/// a co-located other). Returns matches in encounter order.
///
/// `target` is classified as it is now: its kind, an unprobed slot collapsed to File-shape
/// ([`Resource::kind_or_file`]), which lands it on `Interior` — deliberately conservative toward
/// driving (the probe and the target clamp sort out what the slot really is).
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
    tree: &Tree, profiles: &ProfileMap, target: ResourceId, scratch: &mut ScanPath,
) -> SmallVec<[(ProfileId, CoverageClass); 2]> {
    let target_kind = tree.get(target).map_or(ResourceKind::File, Resource::kind_or_file);
    let mut covering: SmallVec<[(ProfileId, CoverageClass); 2]> = SmallVec::new();

    // One upward pass: the ascent collects the segment chain once (target-to-root, the order
    // `classify_chain` consumes), so the candidates at a height-`h` ancestor classify against
    // `&segments[..h]` — their own anchor-relative suffix — instead of re-walking resource → anchor
    // per Profile. This is the per-event routing entry, where the per-candidate re-walk would be
    // quadratic in depth on co-covered trees. No dedup pass is needed: a Profile is anchored at
    // exactly one Resource and the strict ascent visits each Resource once, so a ProfileId cannot
    // repeat across the walk. Inline for 8 names: a source tree's depth below a workspace anchor
    // (`src/foo/bar/baz/qux/file.rs` is 6 deep); 4 spilled on every such path.
    let mut segments: SmallVec<[&str; 8]> = SmallVec::new();
    let mut anchor = target;
    loop {
        for id in tree.profiles(anchor) {
            let Some(profile) = profiles.get(id) else {
                continue;
            };
            if matches!(profile.state(), ProfileState::Pending(_) | ProfileState::Parked) {
                continue;
            }
            let class = classify_chain(profile.config(), &segments, target_kind, scratch);
            if !matches!(class, CoverageClass::Outside) {
                covering.push((id, class));
            }
        }
        // A live slot always carries its segment; a miss means nothing above could classify across
        // the gap — stop ascending, as at a root.
        let (Some(parent), Some(name)) = (tree.parent(anchor), tree.name(anchor)) else {
            break;
        };
        segments.push(name);
        anchor = parent;
    }
    covering
}

/// Each **strict-descendant** Profile of `ancestor`'s subtree that holds its covering ancestors
/// ([`Profile::holds_ancestors`]) **and** has `ancestor` on its transitive
/// [`nearest_covering_ancestor`] chain: what holds `ancestor`'s fire back. `scratch` is the caller's,
/// borrowed where it keeps one, or owned by the iterator.
///
/// A derived, never-cached query over the *transitive nearest-covering-ancestor chain* — **not**
/// the raw Tree subtree and **not** whether `ancestor` covers it directly (a cover is not transitive:
/// an intermediate broader Profile keeps a deeper one on `ancestor`'s chain even where `ancestor`'s
/// own `max_depth`/`pattern` would exclude it). Evaluated fresh at each consult point, never
/// accumulated, so no mid-burst topology move can desynchronise it.
///
/// **Profile-major scan, never subtree-major.** Iterates the Profile map directly
/// ([`ProfileMap::iter`]), keeps each candidate that holds, then tests **strict** Tree-descendancy
/// of its anchor under `ancestor.resource` by an upward parent walk ([`Tree::ancestors`], which
/// starts above the candidate's own anchor). The strict test fails for `ancestor` itself and for
/// any co-anchor Profile sharing its slot. Strict descendancy is a sound superset of `{D : ancestor
/// ∈ chain(D)}` (every [`nearest_covering_ancestor`] hop is a strict Resource-ancestor move, so a
/// contributing `D.resource` is necessarily a Tree-descendant of `ancestor.resource`);
/// [`chain_reaches`] is the exact filter, each witness yielded as it is found.
///
/// Profile-major (`O(profiles × depth)`), not subtree-major (`O(covered slots)`): this consult is
/// hot — `Engine::conclude` runs it on **every** natural fire — and a walk of the Tree's subtree
/// would visit every covered Resource slot beneath the anchor (with `has_per_file_fds`, every covered
/// *file* slot) even where no Profile sits below. The query is existential, so its iteration order
/// is unobservable. With the superset producer `O(depth)`, [`chain_reaches`] re-deriving
/// [`nearest_covering_ancestor`] per hop is the dominant per-witness cost; fine at Profile
/// cardinalities.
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
                && tree.ancestors(profile.resource()).any(|above| above == root)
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
    while let Some(nearest) = nearest_covering_ancestor(tree, profiles, current, scratch) {
        if nearest == ancestor {
            return true;
        }
        current = nearest;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{MAX_SETTLE, NO_EVENTS};
    use specter_core::{
        FS_ROOT_SEGMENT, GlobPattern, ProfileIdentity, ResourceRole, SubtreeScan,
        SubtreeScanBuilder,
    };
    use std::num::NonZeroU32;
    use std::time::Duration;

    /// The subtree `Profile` fixture: `scan` under the supplied `max_settle`, `NO_EVENTS`,
    /// unclassified kind. Coverage is a pure function of `(resource, config)`; the other identity
    /// axes are held constant so every test reads as a config-shape variation.
    fn profile_with(resource: ResourceId, scan: SubtreeScan, max_settle: Duration) -> Profile {
        Profile::new(resource, ProfileIdentity::new(scan, max_settle, NO_EVENTS), None)
    }

    /// [`profile_with`] at the canonical `MAX_SETTLE` — the dominant shape. Tests that need two
    /// co-located Profiles fork identity through `profile_with`'s explicit `max_settle` instead.
    fn profile_at(resource: ResourceId, scan: SubtreeScan) -> Profile {
        profile_with(resource, scan, MAX_SETTLE)
    }

    /// The slot `segment` under `parent`, of `kind`, so the scope predicates have a stable answer.
    fn child(tree: &mut Tree, parent: ResourceId, segment: &str, kind: ResourceKind) -> ResourceId {
        let resource =
            tree.ensure_child(parent, segment, ResourceRole::User).expect("test live parent");
        tree.set_kind(resource, kind);
        resource
    }

    fn glob(source: &str) -> GlobPattern {
        GlobPattern::compile(source).expect("test glob compiles")
    }

    /// The fold's rules over values: a scan and the names below an anchor, with no `Tree` and no
    /// `Profile`. A scope predicate's own arms are `core/scan.rs`'s grid's.
    mod classify_chain {
        use super::*;
        use specter_core::PatternSpec;
        use std::sync::Arc;

        /// The class `config` gives the entry of `kind` at `relative` below its anchor (`""`, the
        /// anchor itself), its names handed as an ascent collects them: the target's first.
        fn class(config: &ScanConfig, relative: &str, kind: ResourceKind) -> CoverageClass {
            let segments: SmallVec<[&str; 8]> = relative.rsplit_terminator('/').collect();
            classify_chain(config, &segments, kind, &mut ScanPath::default())
        }

        /// The scan `builder` builds.
        fn subtree(builder: SubtreeScanBuilder) -> ScanConfig {
            builder.build().into()
        }

        /// The chain `pattern` parses to, anchored at the pattern's literal prefix.
        fn chain(pattern: &str) -> ScanConfig {
            ScanConfig::MatchChain(Arc::new(
                PatternSpec::parse(pattern).expect("test pattern parses"),
            ))
        }

        /// No name is read and every shape descends into depth 0, so the anchor is `Interior`
        /// whatever its kind, under a scan as narrow as one level of `.rs` files and under a chain.
        #[test]
        fn the_anchor_is_interior_under_every_shape() {
            let narrowest =
                subtree(SubtreeScan::builder().pattern(glob("*.rs")).max_depth(NonZeroU32::new(1)));
            for config in [narrowest, chain("/srv/*/log")] {
                for kind in [ResourceKind::Dir, ResourceKind::File] {
                    assert_eq!(
                        class(&config, "", kind),
                        CoverageClass::Interior,
                        "{kind:?} under {config:?}"
                    );
                }
            }
        }

        /// Every name from the anchor down is read, so an exclude of a directory, or a hidden name,
        /// holds for all that lies under it — and past a name it admits.
        #[test]
        fn a_name_refused_above_the_target_refuses_it() {
            let without_a = subtree(SubtreeScan::builder().exclude(glob("a")));
            assert_eq!(class(&without_a, "a/b.rs", ResourceKind::File), CoverageClass::Outside);
            assert_eq!(class(&without_a, "b/a.rs", ResourceKind::File), CoverageClass::Interior);

            let visible = subtree(SubtreeScan::builder());
            assert_eq!(
                class(&visible, ".hidden/leaf.rs", ResourceKind::File),
                CoverageClass::Outside
            );
            assert_eq!(class(&visible, "src/.secret", ResourceKind::Dir), CoverageClass::Outside);
            assert_eq!(class(&visible, "src/leaf.rs", ResourceKind::File), CoverageClass::Interior);
        }

        /// A name above the target is read as a directory and the target as its own kind: a file
        /// pattern passes the directories a file lies under, and a chain's file terminus the
        /// positions above it.
        #[test]
        fn a_name_above_the_target_is_read_as_a_directory() {
            let sources = subtree(SubtreeScan::builder().pattern(glob("src/**/*.rs")));
            assert_eq!(class(&sources, "src/lib.rs", ResourceKind::File), CoverageClass::Interior);
            assert_eq!(
                class(&sources, "lib.rs", ResourceKind::File),
                CoverageClass::Outside,
                "the pattern reads a file's whole path",
            );

            let rust = subtree(SubtreeScan::builder().pattern(glob("*.rs")));
            assert_eq!(
                class(&rust, "src/foo/deeper.rs", ResourceKind::File),
                CoverageClass::Interior,
                "the glob's `*` crosses a `/`",
            );

            let logs = chain("/srv/*/*.log");
            assert_eq!(class(&logs, "app1/x.log", ResourceKind::File), CoverageClass::Interior);
            assert_eq!(class(&logs, "app1/x.txt", ResourceKind::File), CoverageClass::Outside);
        }

        /// The names are read from the anchor down: each prefix is the path from the anchor, as an
        /// exclude and a chain's positions match it.
        #[test]
        fn the_names_are_read_from_the_anchor_down() {
            let under_target = subtree(SubtreeScan::builder().exclude(glob("target/**")));
            assert_eq!(
                class(&under_target, "target", ResourceKind::Dir),
                CoverageClass::Interior,
                "`target/**` matches what lies under `target`, not `target` itself",
            );
            assert_eq!(
                class(&under_target, "target/foo", ResourceKind::Dir),
                CoverageClass::Outside
            );

            let logs = chain("/srv/*/data/*/log");
            assert_eq!(
                class(&logs, "app1/data/box1/log", ResourceKind::Dir),
                CoverageClass::Boundary
            );
            assert_eq!(class(&logs, "app1/etc", ResourceKind::Dir), CoverageClass::Outside);
        }

        /// An admitted directory is a boundary where its shape stops descending, and what lies under
        /// it is outside; a file is its own proof wherever it is admitted.
        #[test]
        fn a_directory_is_a_boundary_where_its_shape_stops_descending() {
            let unbounded = subtree(SubtreeScan::builder());
            assert_eq!(class(&unbounded, "a/b/c", ResourceKind::Dir), CoverageClass::Interior);

            let one_deep = subtree(SubtreeScan::builder().max_depth(NonZeroU32::new(1)));
            assert_eq!(class(&one_deep, "sub", ResourceKind::Dir), CoverageClass::Boundary);
            assert_eq!(class(&one_deep, "f.rs", ResourceKind::File), CoverageClass::Interior);
            assert_eq!(class(&one_deep, "sub/deep", ResourceKind::Dir), CoverageClass::Outside);

            let two_deep = subtree(SubtreeScan::builder().max_depth(NonZeroU32::new(2)));
            assert_eq!(class(&two_deep, "d1", ResourceKind::Dir), CoverageClass::Interior);
            assert_eq!(class(&two_deep, "d1/d2", ResourceKind::Dir), CoverageClass::Boundary);

            let logs = chain("/srv/*/log");
            assert_eq!(class(&logs, "app1", ResourceKind::Dir), CoverageClass::Interior);
            assert_eq!(
                class(&logs, "app1/log", ResourceKind::Dir),
                CoverageClass::Boundary,
                "a matched directory is not explored",
            );
            assert_eq!(
                class(&logs, "app1/log/below", ResourceKind::Dir),
                CoverageClass::Outside,
                "nothing below a terminus is the chain's: a minted watch owns it",
            );
        }
    }

    mod covering_profiles {
        use super::*;

        #[test]
        fn collapses_unprobed_slot_to_interior() {
            // An unprobed slot under a scan one level deep: a boundary were it known for a directory,
            // it routes as a file.
            let mut tree = Tree::new();
            let mut profiles = ProfileMap::new();
            let fs_root = tree.ensure_root(FS_ROOT_SEGMENT, ResourceRole::User);
            let root = child(&mut tree, fs_root, "root", ResourceKind::Dir);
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
    }

    mod nearest_covering_ancestor {
        use super::*;

        #[test]
        fn returns_none_for_orphan_profile() {
            let mut tree = Tree::new();
            let mut profiles = ProfileMap::new();
            let fs_root = tree.ensure_root(FS_ROOT_SEGMENT, ResourceRole::User);
            let root = child(&mut tree, fs_root, "root", ResourceKind::Dir);
            let profile =
                profiles.attach(&mut tree, profile_at(root, SubtreeScan::builder().build()));
            assert!(
                nearest_covering_ancestor(&tree, &profiles, profile, &mut ScanPath::default())
                    .is_none()
            );
        }

        #[test]
        fn walks_up_to_first_covering_ancestor() {
            let mut tree = Tree::new();
            let mut profiles = ProfileMap::new();
            let fs_root = tree.ensure_root(FS_ROOT_SEGMENT, ResourceRole::User);
            let root = child(&mut tree, fs_root, "root", ResourceKind::Dir);
            let a = child(&mut tree, root, "a", ResourceKind::Dir);
            let b = child(&mut tree, a, "b", ResourceKind::Dir);
            let root_profile =
                profiles.attach(&mut tree, profile_at(root, SubtreeScan::builder().build()));
            let profile_a =
                profiles.attach(&mut tree, profile_at(a, SubtreeScan::builder().build()));
            let profile_b =
                profiles.attach(&mut tree, profile_at(b, SubtreeScan::builder().build()));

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
        fn skips_non_covering_ancestor() {
            // root has Profile p_root with recursive=false → does not cover deep descendants. The
            // deeper Profile's resolution must walk past p_root and return None (no further covering
            // ancestor).
            let mut tree = Tree::new();
            let mut profiles = ProfileMap::new();
            let fs_root = tree.ensure_root(FS_ROOT_SEGMENT, ResourceRole::User);
            let root = child(&mut tree, fs_root, "root", ResourceKind::Dir);
            let a = child(&mut tree, root, "a", ResourceKind::Dir);
            let b = child(&mut tree, a, "b", ResourceKind::Dir);
            let _root_profile = profiles.attach(
                &mut tree,
                profile_at(root, SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build()),
            );
            let profile_b =
                profiles.attach(&mut tree, profile_at(b, SubtreeScan::builder().build()));
            assert_eq!(
                nearest_covering_ancestor(&tree, &profiles, profile_b, &mut ScanPath::default()),
                None
            );
        }

        #[test]
        fn excludes_self() {
            // Two co-located Profiles at the anchor; resolution for one must not return itself.
            let mut tree = Tree::new();
            let mut profiles = ProfileMap::new();
            let fs_root = tree.ensure_root(FS_ROOT_SEGMENT, ResourceRole::User);
            let resource = child(&mut tree, fs_root, "root", ResourceKind::Dir);
            let profile_a = profiles.attach(
                &mut tree,
                profile_with(resource, SubtreeScan::builder().build(), Duration::from_secs(6)),
            );
            let profile_b = profiles.attach(
                &mut tree,
                profile_with(resource, SubtreeScan::builder().build(), Duration::from_secs(12)),
            );
            // Both at `/root`, whose one ancestor, `/`, holds no Profile.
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
        fn ties_by_smallest_profile_id() {
            // Two co-located covering Profiles at the same ancestor Resource. Resolution for a deeper
            // Profile picks the smaller ProfileId.
            let mut tree = Tree::new();
            let mut profiles = ProfileMap::new();
            let fs_root = tree.ensure_root(FS_ROOT_SEGMENT, ResourceRole::User);
            let root = child(&mut tree, fs_root, "root", ResourceKind::Dir);
            let leaf = child(&mut tree, root, "leaf", ResourceKind::Dir);
            // Two distinct Profiles at root, distinct config_hashes via differing max_settle (makes
            // them separate Profiles).
            let root_profile_a = profiles.attach(
                &mut tree,
                profile_with(root, SubtreeScan::builder().build(), Duration::from_secs(6)),
            );
            let root_profile_b = profiles.attach(
                &mut tree,
                profile_with(root, SubtreeScan::builder().build(), Duration::from_secs(12)),
            );
            let leaf_profile =
                profiles.attach(&mut tree, profile_at(leaf, SubtreeScan::builder().build()));

            let smaller = std::cmp::min(root_profile_a, root_profile_b);
            assert_eq!(
                nearest_covering_ancestor(&tree, &profiles, leaf_profile, &mut ScanPath::default()),
                Some(smaller),
            );
        }

        #[test]
        fn skips_resource_ancestor_lacking_profile() {
            // root(profiled, recursive) → a(NO profile) → b(profiled). The walk from `b` skips the
            // Profile-less Resource `a` and resolves to `root_profile` two Resource-hops up.
            let mut tree = Tree::new();
            let mut profiles = ProfileMap::new();
            let fs_root = tree.ensure_root(FS_ROOT_SEGMENT, ResourceRole::User);
            let root = child(&mut tree, fs_root, "root", ResourceKind::Dir);
            let a = child(&mut tree, root, "a", ResourceKind::Dir);
            let b = child(&mut tree, a, "b", ResourceKind::Dir);
            let root_profile =
                profiles.attach(&mut tree, profile_at(root, SubtreeScan::builder().build()));
            // `a` deliberately carries no Profile.
            let profile_b =
                profiles.attach(&mut tree, profile_at(b, SubtreeScan::builder().build()));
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

        /// The ascent hands the fold its names from the ancestor down: an ancestor whose scan
        /// excludes `b` covers the watch two names below it at `a/b`, and not the one at `b/a`.
        #[test]
        fn reads_the_names_from_the_ancestor_down() {
            let mut tree = Tree::new();
            let mut profiles = ProfileMap::new();
            let fs_root = tree.ensure_root(FS_ROOT_SEGMENT, ResourceRole::User);
            let root = child(&mut tree, fs_root, "root", ResourceKind::Dir);
            let a = child(&mut tree, root, "a", ResourceKind::Dir);
            let a_b = child(&mut tree, a, "b", ResourceKind::Dir);
            let b = child(&mut tree, root, "b", ResourceKind::Dir);
            let b_a = child(&mut tree, b, "a", ResourceKind::Dir);
            let ancestor = profiles.attach(
                &mut tree,
                profile_at(root, SubtreeScan::builder().exclude(glob("b")).build()),
            );
            let under_a =
                profiles.attach(&mut tree, profile_at(a_b, SubtreeScan::builder().build()));
            let under_b =
                profiles.attach(&mut tree, profile_at(b_a, SubtreeScan::builder().build()));

            assert_eq!(
                nearest_covering_ancestor(&tree, &profiles, under_a, &mut ScanPath::default()),
                Some(ancestor),
                "`a/b` passes an exclude of `b`",
            );
            assert_eq!(
                nearest_covering_ancestor(&tree, &profiles, under_b, &mut ScanPath::default()),
                None,
                "`b/a` lies under the excluded `b`",
            );
        }
    }

    mod holding_descendants {
        use super::*;
        use specter_core::{
            ActiveBurst, BurstFinish, EntryNotes, PathScope, PreFireBurst, TimerId, WindowOpening,
            WindowTrigger,
        };
        use std::time::Instant;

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

        /// A Profile at `resource` driven into a pre-fire burst `opened` by what asked it for quiet,
        /// if anything did. Phase is `Batching` — the lightest `Active` state (no `ProbeSlot`, so
        /// no correlation plumbing and no armed-slot Drop tripwire at test teardown); the synthetic
        /// timer ids are never inspected (these Profiles are never stepped).
        fn attach_active(
            tree: &mut Tree, profiles: &mut ProfileMap, resource: ResourceId,
            builder: SubtreeScanBuilder, opened: Option<WindowOpening>,
        ) -> ProfileId {
            let mut profile = profile_at(resource, builder.build());
            profile.transition_state(ProfileState::Active(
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
            profiles.attach(tree, profile)
        }

        #[test]
        fn follows_transitive_chain_not_subtree() {
            // a(recursive, max_depth=1) → mid(recursive, unbounded) → deep(holding). `a` does NOT
            // directly cover `deep` (depth 2 > max_depth 1), but `deep`'s nearest-covering-ancestor
            // chain is deep → p_mid → p_a, so the predicate is true *via the intermediate broader
            // Profile*. Pins: the query is the transitive chain, not the raw subtree filtered by
            // whether `a` covers each Profile directly.
            let mut tree = Tree::new();
            let mut profiles = ProfileMap::new();
            let fs_root = tree.ensure_root(FS_ROOT_SEGMENT, ResourceRole::User);
            let a = child(&mut tree, fs_root, "a", ResourceKind::Dir);
            let mid = child(&mut tree, a, "mid", ResourceKind::Dir);
            let deep = child(&mut tree, mid, "deep", ResourceKind::Dir);
            let profile_a = attach_idle(
                &mut tree,
                &mut profiles,
                a,
                SubtreeScan::builder().max_depth(NonZeroU32::new(1)),
            );
            let _ = attach_idle(&mut tree, &mut profiles, mid, SubtreeScan::builder());
            let _ = attach_active(
                &mut tree,
                &mut profiles,
                deep,
                SubtreeScan::builder(),
                Some(asked()),
            );

            assert!(
                covering_profiles(&tree, &profiles, deep, &mut ScanPath::default())
                    .iter()
                    .all(|&(covering, _)| covering != profile_a),
                "premise: `a` does not cover `deep` (depth 2 > max_depth 1)",
            );
            assert!(
                has_holding_descendant(&tree, &profiles, profile_a, &mut ScanPath::default()),
                "true via the transitive chain deep → p_mid → p_a",
            );
            // Sanity: with the deep Profile Idle the predicate is false.
            let mut profiles_idle = ProfileMap::new();
            let mut tree2 = Tree::new();
            let fs_root2 = tree2.ensure_root(FS_ROOT_SEGMENT, ResourceRole::User);
            let a2 = child(&mut tree2, fs_root2, "a", ResourceKind::Dir);
            let mid2 = child(&mut tree2, a2, "mid", ResourceKind::Dir);
            let deep2 = child(&mut tree2, mid2, "deep", ResourceKind::Dir);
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
        fn excludes_co_anchor_profile() {
            // Two Profiles co-located at the ancestor's own Resource. The strict-subtree DFS starts
            // at `root`'s *children*, so a co-anchor Profile whose burst holds does NOT make the
            // predicate true for its sibling.
            let mut tree = Tree::new();
            let mut profiles = ProfileMap::new();
            let fs_root = tree.ensure_root(FS_ROOT_SEGMENT, ResourceRole::User);
            let root = child(&mut tree, fs_root, "root", ResourceKind::Dir);
            let profile_a = attach_idle(&mut tree, &mut profiles, root, SubtreeScan::builder());
            // A second, distinct Profile co-located at the same Resource: differing `recursive` ⇒
            // differing config_hash (two Profiles sharing a slot must differ in identity). Its config
            // is irrelevant to the assertion — the exclusion is purely structural (the DFS starts
            // at `root`'s children).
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
        fn yields_each_holder_among_idle_siblings() {
            // root → {c1(Idle), c2(holding), c3(holding)}: each holder is yielded, the idle sibling
            // not, and a first suffices for the predicate.
            let mut tree = Tree::new();
            let mut profiles = ProfileMap::new();
            let fs_root = tree.ensure_root(FS_ROOT_SEGMENT, ResourceRole::User);
            let root = child(&mut tree, fs_root, "root", ResourceKind::Dir);
            let c1 = child(&mut tree, root, "c1", ResourceKind::Dir);
            let c2 = child(&mut tree, root, "c2", ResourceKind::Dir);
            let c3 = child(&mut tree, root, "c3", ResourceKind::Dir);
            let root_profile = attach_idle(&mut tree, &mut profiles, root, SubtreeScan::builder());
            let _ = attach_idle(&mut tree, &mut profiles, c1, SubtreeScan::builder());
            let profile_c2 =
                attach_active(&mut tree, &mut profiles, c2, SubtreeScan::builder(), Some(asked()));
            let profile_c3 =
                attach_active(&mut tree, &mut profiles, c3, SubtreeScan::builder(), Some(asked()));
            let holders: Vec<ProfileId> =
                holding_descendants(&tree, &profiles, root_profile, ScanPath::default()).collect();
            assert_eq!(holders, [profile_c2, profile_c3], "in the map's order");
            assert!(has_holding_descendant(
                &tree,
                &profiles,
                root_profile,
                &mut ScanPath::default()
            ));
        }

        #[test]
        fn false_for_a_cold_descendant() {
            // A descendant's burst that nothing asked for quiet holds no ancestor; the same burst
            // asked for quiet does.
            let topo = |opened: Option<WindowOpening>| {
                let mut tree = Tree::new();
                let mut profiles = ProfileMap::new();
                let fs_root = tree.ensure_root(FS_ROOT_SEGMENT, ResourceRole::User);
                let root = child(&mut tree, fs_root, "root", ResourceKind::Dir);
                let c = child(&mut tree, root, "c", ResourceKind::Dir);
                let root_profile =
                    attach_idle(&mut tree, &mut profiles, root, SubtreeScan::builder());
                let _ = attach_active(&mut tree, &mut profiles, c, SubtreeScan::builder(), opened);
                has_holding_descendant(&tree, &profiles, root_profile, &mut ScanPath::default())
            };
            assert!(!topo(None), "a cold descendant holds no one");
            assert!(topo(Some(asked())), "the same descendant asked for quiet holds its ancestor");
        }

        #[test]
        fn chain_uses_min_profile_id_tie_break() {
            // a(recursive) → mid → deep(holding), with two co-located covering Profiles at `mid`.
            // `chain_reaches` climbs `nearest_covering_ancestor`, whose co-anchor tie-break is the
            // smallest ProfileId — deterministically resolving `deep`'s first hop and still reaching
            // `profile_a`.
            let mut tree = Tree::new();
            let mut profiles = ProfileMap::new();
            let fs_root = tree.ensure_root(FS_ROOT_SEGMENT, ResourceRole::User);
            let a = child(&mut tree, fs_root, "a", ResourceKind::Dir);
            let mid = child(&mut tree, a, "mid", ResourceKind::Dir);
            let deep = child(&mut tree, mid, "deep", ResourceKind::Dir);
            let profile_a = attach_idle(&mut tree, &mut profiles, a, SubtreeScan::builder());
            // Two distinct co-located Profiles at `mid`: differing `recursive` ⇒ differing
            // config_hash ⇒ separate ProfileIds. Both still cover `deep` (it is their depth-1 child,
            // which a non-recursive Profile also covers), so the chain hop is a real
            // smallest-covering-id tie-break, not a fallback to the only covering one.
            let mid_profile_1 = attach_idle(&mut tree, &mut profiles, mid, SubtreeScan::builder());
            let mid_profile_2 = attach_idle(
                &mut tree,
                &mut profiles,
                mid,
                SubtreeScan::builder().max_depth(NonZeroU32::new(1)),
            );
            let deep_profile = attach_active(
                &mut tree,
                &mut profiles,
                deep,
                SubtreeScan::builder(),
                Some(asked()),
            );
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
}
