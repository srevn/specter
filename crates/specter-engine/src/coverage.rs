//! The coverage relation, its proof-object refinement, and the reconfirm query built on it.
//!
//! [`classify`] folds the scope predicate over the names from an anchor down to a target —
//! [`specter_core::ScanConfig::accepts`] at each, the single source of the predicate, shared with
//! the walker — then refines an admitted directory by the shape's recursion edge
//! ([`specter_core::ScanConfig::descends_into`]) into [`CoverageClass`]. The class per-event routing
//! reads ([`covering_profiles`]) decides whether an `FsEvent` at a slot drives a Profile's burst.
//!
//! [`holding_descendants`] is the pure query answering, fresh at each consult point, "which Profiles
//! below this one, holding their covering ancestors, have it on their chain?" ([`chain_reaches`],
//! where any class but `Outside` is a cover), and [`holding_runs`] its sibling over the runs kept
//! past their watches — whether either has a first ([`is_held`]) is the condition a `Draining` burst
//! is released on.
//!
//! Two consults are hot, which is why every entry point threads a caller-owned [`ScanPath`] scratch
//! instead of allocating per call: per-event routing ([`covering_profiles`], once per delivered
//! `FsEvent`) and the per-fire Draining gate (`Engine::conclude` consults [`is_held`] on **every
//! natural fire**, where the sweep asks it of the draining watches alone). Engine callers pass
//! `Engine.coverage_scratch`, but a watch's account, which holds the engine shared and is not hot,
//! a fresh one ([`crate::Watch::state`]); tests hold a local. The same economy drives the walk shape:
//! the upward-walking queries collect the target's names once and classify every candidate Profile
//! against the names below its anchor ([`classify`]), rather than walking from the target to each
//! candidate's anchor again.

use crate::model::{OrphanRun, Profile, ProfileMap, Resource, Tree};
use smallvec::SmallVec;
use specter_core::{ProfileId, ResourceId, ResourceKind, ScanConfig, ScanPath};
use std::borrow::BorrowMut;

/// Where a target sits relative to a Profile's **proof object** — the `(path, attribute)` cells that
/// actually fold into `dir_hash` / `leaf_hash` — not merely whether the scope predicate admits it.
///
/// - [`Self::Outside`] — a name from the anchor down to the target is refused by
///   [`specter_core::ScanConfig::accepts`]. The target contributes nothing to this Profile.
/// - [`Self::Boundary`] — every name admitted, but the scan shape does not descend below the target.
///   **Dir-only by construction**: a covered Dir at depth `d` with `descends_into(d)` false. The
///   walker records such a Dir as `DirChild::Uncovered(fs_id)`, so the proof object folds only its
///   *identity* where the parent enumerated it — member churn inside it is invisible to every
///   verdict. A Dir at the `max_depth` rim and every `MatchChain` terminus Dir land here.
/// - [`Self::Interior`] — the proof object observes the node's content: the anchor (depth 0, which
///   every shape descends into), every covered Leaf (`leaf_hash` folds where the parent enumerated
///   it — a leaf's interior *is* its content), and every covered Dir the shape descends into.
///
/// Neither the pre-fire target nor the watch a commit asks for reads this classification: both read
/// what the snapshot listed.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum CoverageClass {
    Outside,
    Boundary,
    Interior,
}

/// The class `config` gives the entry `names` lead to from its anchor, read as `target_kind`. `names`
/// come target first, the order an upward Tree walk collects them, and the fold reads them reversed.
/// None is the anchor itself: the fold reads no name, and every shape descends into depth 0, so it
/// is [`CoverageClass::Interior`].
///
/// Each name is read through [`ScanConfig::accepts`] at its path from the anchor: those above the
/// target as [`ResourceKind::Dir`] (a non-Dir parent has no children), the target's own, `names[0]`,
/// as `target_kind`. An admitted directory is then refined by the shape's recursion edge.
///
/// The walker reads its entries through the same predicate, so pattern, exclude, depth and hidden
/// semantics co-evolve across the two. They agree only because both measure from the same origin:
/// this builds each name's path from the anchor, and the walker measures every dirent from the anchor
/// shipped on `ProbeRequest::Subtree`'s `anchor_path`. A walker measuring from a deeper recursion
/// root would silently diverge here.
fn classify(
    config: &ScanConfig, names: &[&str], target_kind: ResourceKind, scratch: &mut ScanPath,
) -> CoverageClass {
    // One incremental build into the caller-owned `scratch` (capacity retained across calls;
    // `clear()` per call so the cross-call residue is never observable). An early `return` mid-walk
    // leaves `scratch` dirty; the next entry's `clear()` is the reset.
    scratch.clear();
    for (index, name) in names.iter().enumerate().rev() {
        scratch.push(name);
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

/// Walk `target` and its strict ancestors looking for Profiles whose class of `target` is not
/// `Outside`, pairing each with its [`CoverageClass`] — the per-Profile class feeds the routing
/// guard's proof-relevance fork (the same slot can be `Interior` for one Profile and `Boundary` for
/// a co-located other). Returns matches in encounter order.
///
/// `target` is classified as it is now: its kind, an unprobed slot collapsed to File-shape
/// ([`Resource::kind_or_file`]), which lands it on `Interior` — deliberately conservative toward
/// driving (the probe and the target clamp sort out what the slot really is).
///
/// **A Profile that holds no anchor is filtered at the source — load-bearing routing policy, not
/// belt-and-braces.** It holds no watch on its anchor of its own, but the anchor *slot* can stay
/// kernel-watched through another claim — a co-anchored Profile's, a view's, the one another watch
/// stands on — so events at it do pass the head guard and would otherwise dispatch here. An event
/// at a slot such a watch stands on, or is anchored at, sends it down its path instead
/// ([`crate::Engine::reobserve`], [`crate::Engine::depart`]). Filtering here makes the routing
/// contract explicit: covering-Profile dispatch (Standard burst, anchor terminal event) only sees
/// Profiles that hold their anchor.
#[must_use]
pub(crate) fn covering_profiles(
    tree: &Tree, profiles: &ProfileMap, target: ResourceId, scratch: &mut ScanPath,
) -> SmallVec<[(ProfileId, CoverageClass); 2]> {
    let target_kind = tree.get(target).map_or(ResourceKind::File, Resource::kind_or_file);
    let mut covering: SmallVec<[(ProfileId, CoverageClass); 2]> = SmallVec::new();

    // One upward pass: the ascent collects the names once (target first, the order [`classify`]
    // reads), so the candidates at a height-`h` ancestor classify against `&names[..h]` — the names
    // below their own anchor — instead of re-walking resource → anchor per Profile. This is the
    // per-event routing entry, where the per-candidate re-walk would be quadratic in depth on
    // co-covered trees. No dedup pass is needed: a Profile is anchored at exactly one Resource and
    // the strict ascent visits each Resource once, so a ProfileId cannot repeat across the walk.
    // Inline for 8 names: the ascent pushes one at every slot up to `/`, whatever anchors it passes,
    // so an event more than eight names below `/` spills them to the heap.
    let mut names: SmallVec<[&str; 8]> = SmallVec::new();
    let mut anchor = target;
    loop {
        for (id, profile) in profiles.anchored_at(tree, anchor) {
            if !profile.state().holds_anchor() {
                continue;
            }
            let class = classify(profile.config(), &names, target_kind, scratch);
            if !matches!(class, CoverageClass::Outside) {
                covering.push((id, class));
            }
        }
        // A live slot always carries its segment; a miss means nothing above could classify across
        // the gap — stop ascending, as at a root.
        let (Some(parent), Some(name)) = (tree.parent(anchor), tree.name(anchor)) else {
            break;
        };
        names.push(name);
        anchor = parent;
    }
    covering
}

/// Each Profile anchored strictly below `ancestor` that holds its covering ancestors
/// ([`Profile::holds_ancestors`]) **and** has `ancestor` on its chain ([`chain_reaches`]): what holds
/// `ancestor`'s fire back. `scratch` is the caller's, borrowed where it keeps one, or owned by the
/// iterator.
///
/// A derived, never-cached query over the chain — **not** the raw Tree subtree and **not** whether
/// `ancestor` covers a holder directly (a cover is not transitive: an intermediate broader Profile
/// keeps a deeper one on `ancestor`'s chain even where `ancestor`'s own `max_depth`/`pattern` would
/// exclude it). Evaluated fresh at each consult point, never accumulated, so no mid-burst topology
/// move can desynchronise it.
///
/// **Profile-major scan, never subtree-major** (`O(profiles × depth)`, not `O(covered slots)`): this
/// consult is hot — `Engine::conclude` runs it on **every** natural fire — and a walk of the Tree's
/// subtree would visit every covered Resource slot beneath the anchor (under a mask that hears files,
/// every covered *file* slot) even where no Profile sits below.
pub(crate) fn holding_descendants<'a>(
    tree: &'a Tree, profiles: &'a ProfileMap, ancestor: &'a Profile,
    mut scratch: impl BorrowMut<ScanPath>,
) -> impl Iterator<Item = ProfileId> {
    profiles.iter().filter_map(move |(descendant, profile)| {
        // The hold first; then strict descendancy by parent pointers alone — `Tree::ancestors` starts
        // above `descendant`'s own anchor, so `ancestor` and its co-anchors fail it — which spares
        // a holder outside `ancestor`'s tree the climb's scans; and only then the climb, the
        // costliest term. It starts from the anchor as its Profile holds it, for no read of a Profile
        // kinds its own anchor's slot: a holder holds its anchor, so it has a kind, and a directory
        // is the side that holds, a `pattern` passing what it would refuse as a file.
        (profile.holds_ancestors()
            && tree.ancestors(profile.resource()).any(|above| above == ancestor.resource())
            && chain_reaches(
                tree,
                profiles,
                profile.resource(),
                profile.kind().unwrap_or(ResourceKind::Dir),
                ancestor,
                scratch.borrow_mut(),
            ))
        .then_some(descendant)
    })
}

/// Each run kept past its watch that holds `ancestor`'s fire back: one of `name`, the name of
/// `ancestor`'s watch, wherever it stands, for one watch's commands never run two at once; or one
/// that holds it as its watch's burst did, standing strictly below `ancestor`, as the kind its watch
/// held of its anchor, with `ancestor` on its chain ([`chain_reaches`]). A run that is both is one
/// holder. `scratch` is as [`holding_descendants`]' is.
pub(crate) fn holding_runs<'a>(
    tree: &'a Tree, profiles: &'a ProfileMap, ancestor: &'a Profile, name: &'a str,
    mut scratch: impl BorrowMut<ScanPath>,
) -> impl Iterator<Item = &'a OrphanRun> {
    profiles.orphan_runs().filter(move |run| {
        if run.sub.name == name {
            return true;
        }
        tree.ancestors(run.anchor).any(|above| above == ancestor.resource())
            && chain_reaches(tree, profiles, run.anchor, run.kind, ancestor, scratch.borrow_mut())
    })
}

/// Whether anything holds `ancestor`'s fire back, its watch named `name`: a watch below it
/// ([`holding_descendants`]), or a run kept past one or past a watch of its name ([`holding_runs`]).
/// A `Draining` burst is released once it goes false.
pub(crate) fn is_held(
    tree: &Tree, profiles: &ProfileMap, ancestor: &Profile, name: &str, scratch: &mut ScanPath,
) -> bool {
    holding_descendants(tree, profiles, ancestor, &mut *scratch).next().is_some()
        || holding_runs(tree, profiles, ancestor, name, scratch).next().is_some()
}

/// Whether `ancestor` is on the chain of a holder that stands at `anchor`, which it holds as `kind`:
/// the holder's place. The chain is each watch whose scan covers that place, and, in turn, each whose
/// scan covers, as a directory, the anchor of a watch on the chain. A scan covers a place below its
/// anchor that [`classify`] does not class [`CoverageClass::Outside`]: a boundary is a cover, so
/// the hold passes through a dynamic watch to the matches on its termini, and through a watch that
/// lists a nested anchor without reading into it.
fn chain_reaches(
    tree: &Tree, profiles: &ProfileMap, anchor: ResourceId, mut kind: ResourceKind,
    ancestor: &Profile, scratch: &mut ScanPath,
) -> bool {
    // A slot at a time. The nearest slot above at which a watch anchored there covers the place the
    // climb last started from is a hop, and the climb starts again from it; `ancestor` answers for
    // itself at its own anchor. That is the whole chain because `classify` reads each name above
    // its target as a directory: a scan that covers a place covers each slot on the way down to it,
    // so a watch on the chain covers each place the climb starts from below its anchor.
    let mut names: SmallVec<[&str; 8]> = SmallVec::new();
    let mut current = anchor;
    loop {
        // Past the root, `ancestor` is anchored nowhere above. A live slot always carries its
        // segment: `None` means `current` went stale, which a `&Tree` walk cannot produce, and
        // nothing above could classify across the gap anyway.
        let (Some(above), Some(name)) = (tree.parent(current), tree.name(current)) else {
            return false;
        };
        names.push(name);
        if above == ancestor.resource() {
            return !matches!(
                classify(ancestor.config(), &names, kind, scratch),
                CoverageClass::Outside
            );
        }
        // A watch that waits for its anchor makes a hop too: its scan says where its tree would
        // reach.
        if profiles.anchored_at(tree, above).any(|(_, anchored)| {
            !matches!(classify(anchored.config(), &names, kind, scratch), CoverageClass::Outside)
        }) {
            // A hop has a slot below it, so it is a directory, whatever is anchored there.
            names.clear();
            kind = ResourceKind::Dir;
        }
        current = above;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ProfileIdentity;
    use crate::testkit::{MAX_SETTLE, NO_EVENTS};
    use specter_core::{DescentWitness, GlobPattern, SubtreeScan, SubtreeScanBuilder};
    use std::num::NonZeroU32;
    use std::time::Duration;

    /// The subtree `Profile` fixture: `scan` under the supplied `max_settle`, `NO_EVENTS`, at rest
    /// holding its anchor as `kind`. Coverage reads a Profile's anchor, the kind it holds it as and
    /// its scan; the other identity axes are held constant so every test reads as a config-shape
    /// variation.
    fn profile_with(
        resource: ResourceId, kind: ResourceKind, scan: SubtreeScan, max_settle: Duration,
    ) -> Profile {
        let identity = ProfileIdentity::new(scan, max_settle, NO_EVENTS);
        let mut profile = Profile::new(resource, identity, DescentWitness::Unobserved);
        let _ = profile.materialize_anchor(kind);
        profile
    }

    /// [`profile_with`] holding a directory at the canonical `MAX_SETTLE` — the dominant shape. Tests
    /// that need two co-located Profiles fork identity through `profile_with`'s explicit `max_settle`
    /// instead.
    fn profile_at(resource: ResourceId, scan: SubtreeScan) -> Profile {
        profile_with(resource, ResourceKind::Dir, scan, MAX_SETTLE)
    }

    /// The slot `segment` under `parent`, of `kind`, so the scope predicates have a stable answer.
    fn child(tree: &mut Tree, parent: ResourceId, segment: &str, kind: ResourceKind) -> ResourceId {
        let resource = tree.ensure_child(parent, segment).expect("test live parent");
        tree.set_kind(resource, kind);
        resource
    }

    fn glob(source: &str) -> GlobPattern {
        GlobPattern::compile(source).expect("test glob compiles")
    }

    /// The fold's rules over values: a scan and the names below an anchor, with no `Tree` and no
    /// `Profile`. A scope predicate's own arms are `core/scan.rs`'s grid's.
    mod classify {
        use super::*;
        use specter_core::PatternSpec;

        /// The class `config` gives the entry of `kind` at `relative` below its anchor (`""`, the
        /// anchor itself), its names handed as an ascent collects them: the target's first.
        fn class(config: &ScanConfig, relative: &str, kind: ResourceKind) -> CoverageClass {
            let names: SmallVec<[&str; 8]> = relative.rsplit_terminator('/').collect();
            classify(config, &names, kind, &mut ScanPath::default())
        }

        /// The scan `builder` builds.
        fn subtree(builder: SubtreeScanBuilder) -> ScanConfig {
            builder.build().into()
        }

        /// The scan that walks the chain `pattern` matches below its prefix.
        fn chain(pattern: &str) -> ScanConfig {
            ScanConfig::MatchChain(PatternSpec::parse(pattern).expect("test pattern parses").chain)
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
            let mut tree = Tree::default();
            let mut profiles = ProfileMap::default();
            let fs_root = tree.ensure_root();
            let root = child(&mut tree, fs_root, "root", ResourceKind::Dir);
            let profile = profiles.attach(
                &mut tree,
                profile_at(root, SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build()),
            );
            let unprobed = tree.ensure_child(root, "sub").expect("test live parent");
            assert!(tree.get(unprobed).unwrap().kind().is_none());
            let got = covering_profiles(&tree, &profiles, unprobed, &mut ScanPath::default());
            assert_eq!(got.as_slice(), &[(profile, CoverageClass::Interior)]);
        }
    }

    /// The climb's rules over a place and the watches attached above it.
    mod chain_reaches {
        use super::*;

        /// Whether the watch `ancestor` is on the chain of a holder at `anchor`, a directory.
        fn reaches(
            tree: &Tree, profiles: &ProfileMap, anchor: ResourceId, ancestor: ProfileId,
        ) -> bool {
            let ancestor = profiles.get(ancestor).expect("an attached watch");
            let mut scratch = ScanPath::default();
            chain_reaches(tree, profiles, anchor, ResourceKind::Dir, ancestor, &mut scratch)
        }

        /// The climb starts above the holder's slot, so a watch anchored there is not reached, and
        /// ends at the root, so neither is a watch beside the holder's path.
        #[test]
        fn a_watch_not_anchored_above_the_holder_is_not_reached() {
            let mut tree = Tree::default();
            let mut profiles = ProfileMap::default();
            let fs_root = tree.ensure_root();
            let root = child(&mut tree, fs_root, "root", ResourceKind::Dir);
            let a = child(&mut tree, root, "a", ResourceKind::Dir);
            let b = child(&mut tree, root, "b", ResourceKind::Dir);
            let [at_root, at_a, at_b] = [root, a, b].map(|resource| {
                profiles.attach(&mut tree, profile_at(resource, SubtreeScan::builder().build()))
            });
            assert!(reaches(&tree, &profiles, a, at_root));
            assert!(!reaches(&tree, &profiles, a, at_a), "the holder's own slot");
            assert!(!reaches(&tree, &profiles, a, at_b), "a slot beside its path");
        }

        /// A slot no watch is anchored at is passed and its name kept, and a watch answers for itself
        /// beside one that covers: of the two at `/root`, the unbounded one covers `b` two names
        /// below it, and the one a level deep does not.
        #[test]
        fn a_watch_is_reached_by_the_names_down_to_the_holder() {
            let mut tree = Tree::default();
            let mut profiles = ProfileMap::default();
            let fs_root = tree.ensure_root();
            let root = child(&mut tree, fs_root, "root", ResourceKind::Dir);
            let a = child(&mut tree, root, "a", ResourceKind::Dir);
            let b = child(&mut tree, a, "b", ResourceKind::Dir);
            let [unbounded, one_level] = [None, NonZeroU32::new(1)].map(|max_depth| {
                let scan = SubtreeScan::builder().max_depth(max_depth).build();
                profiles.attach(&mut tree, profile_at(root, scan))
            });
            assert!(reaches(&tree, &profiles, b, unbounded));
            assert!(!reaches(&tree, &profiles, b, one_level));
        }

        /// The climb hands the fold its names from the ancestor down: a watch whose scan excludes
        /// `b` reaches the holder at `a/b`, and not the one at `b/a`.
        #[test]
        fn the_names_are_read_from_the_ancestor_down() {
            let mut tree = Tree::default();
            let mut profiles = ProfileMap::default();
            let fs_root = tree.ensure_root();
            let root = child(&mut tree, fs_root, "root", ResourceKind::Dir);
            let a = child(&mut tree, root, "a", ResourceKind::Dir);
            let a_b = child(&mut tree, a, "b", ResourceKind::Dir);
            let b = child(&mut tree, root, "b", ResourceKind::Dir);
            let b_a = child(&mut tree, b, "a", ResourceKind::Dir);
            let without_b = profiles.attach(
                &mut tree,
                profile_at(root, SubtreeScan::builder().exclude(glob("b")).build()),
            );
            assert!(reaches(&tree, &profiles, a_b, without_b), "`a/b` passes an exclude of `b`");
            assert!(
                !reaches(&tree, &profiles, b_a, without_b),
                "`b/a` lies under the excluded `b`"
            );
        }

        /// Each watch at a slot whose scan covers the holder is reached, whatever its number.
        #[test]
        fn each_watch_that_covers_at_a_slot_is_reached() {
            let mut tree = Tree::default();
            let mut profiles = ProfileMap::default();
            let fs_root = tree.ensure_root();
            let root = child(&mut tree, fs_root, "root", ResourceKind::Dir);
            let leaf = child(&mut tree, root, "leaf", ResourceKind::Dir);
            let first =
                profiles.attach(&mut tree, profile_at(root, SubtreeScan::builder().build()));
            let second =
                profiles.attach(&mut tree, profile_at(root, SubtreeScan::builder().build()));
            for watch in [first, second] {
                assert!(reaches(&tree, &profiles, leaf, watch), "{watch:?}");
            }
        }
    }

    mod holding_descendants {
        use super::*;
        use crate::model::{
            ActiveBurst, EntryNotes, PathScope, PreFireBurst, ProfileState, WindowOpening,
        };
        use specter_core::{TimerId, WindowTrigger};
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

        /// A Profile at `resource`, holding it as its slot is kinded, driven into a pre-fire burst
        /// `opened` by what asked it for quiet, if anything did. Phase is `Batching` — the lightest
        /// `Active` state (no `ProbeSlot`, so no correlation plumbing and no armed-slot Drop tripwire
        /// at test teardown); the synthetic timer ids are never inspected (these Profiles are never
        /// stepped).
        fn attach_active(
            tree: &mut Tree, profiles: &mut ProfileMap, resource: ResourceId,
            builder: SubtreeScanBuilder, opened: Option<WindowOpening>,
        ) -> ProfileId {
            let kind = tree.get(resource).and_then(Resource::kind).expect("a slot `child` made");
            let mut profile = profile_with(resource, kind, builder.build(), MAX_SETTLE);
            profile.transition_state(ProfileState::Active(ActiveBurst::PreFire(Box::new(
                PreFireBurst::new(
                    TimerId::from(1),
                    EntryNotes::default(),
                    PathScope::default(),
                    opened,
                    Instant::now(),
                    false,
                    Duration::ZERO,
                    |_| TimerId::from(2),
                ),
            ))));
            profiles.attach(tree, profile)
        }

        /// Whether a watch below the watch `ancestor` holds its run back.
        fn held(tree: &Tree, profiles: &ProfileMap, ancestor: ProfileId) -> bool {
            let ancestor = profiles.get(ancestor).expect("an attached watch");
            holding_descendants(tree, profiles, ancestor, ScanPath::default()).next().is_some()
        }

        #[test]
        fn follows_transitive_chain_not_subtree() {
            // a(recursive, max_depth=1) → mid(recursive, unbounded) → deep(holding). `a` does NOT
            // directly cover `deep` (depth 2 > max_depth 1), but `deep`'s chain climbs to `mid`,
            // whose watch covers it, and on from `mid`, which `a` covers as a boundary, so the
            // predicate is true *via the intermediate broader Profile*. Pins: the query is the
            // transitive chain, not the raw subtree filtered by whether `a` covers each Profile
            // directly.
            let mut tree = Tree::default();
            let mut profiles = ProfileMap::default();
            let fs_root = tree.ensure_root();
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
                held(&tree, &profiles, profile_a),
                "true via the transitive chain deep → p_mid → p_a",
            );
            // Sanity: with the deep Profile Idle the predicate is false.
            let mut profiles_idle = ProfileMap::default();
            let mut tree2 = Tree::default();
            let fs_root2 = tree2.ensure_root();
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
            assert!(!held(&tree2, &profiles_idle, profile_a2));
        }

        #[test]
        fn excludes_co_anchor_profile() {
            // Two Profiles co-located at the ancestor's own Resource. The strict-descendancy ascent
            // starts above a candidate's own anchor, so a co-anchor Profile whose burst holds does
            // NOT make the predicate true for its sibling.
            let mut tree = Tree::default();
            let mut profiles = ProfileMap::default();
            let fs_root = tree.ensure_root();
            let root = child(&mut tree, fs_root, "root", ResourceKind::Dir);
            let profile_a = attach_idle(&mut tree, &mut profiles, root, SubtreeScan::builder());
            let _ = attach_active(
                &mut tree,
                &mut profiles,
                root,
                SubtreeScan::builder(),
                Some(asked()),
            );
            assert!(
                !held(&tree, &profiles, profile_a),
                "a co-anchor Profile is not a strict descendant",
            );
        }

        #[test]
        fn yields_each_holder_among_idle_siblings() {
            // root → {c1(Idle), c2(holding), c3(holding)}: each holder is yielded, the idle sibling
            // not, and a first suffices for the predicate.
            let mut tree = Tree::default();
            let mut profiles = ProfileMap::default();
            let fs_root = tree.ensure_root();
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
            let ancestor = profiles.get(root_profile).expect("an attached watch");
            let holders: Vec<ProfileId> =
                holding_descendants(&tree, &profiles, ancestor, ScanPath::default()).collect();
            assert_eq!(holders, [profile_c2, profile_c3], "in the map's order");
            assert!(held(&tree, &profiles, root_profile));
        }

        #[test]
        fn false_for_a_cold_descendant() {
            // A descendant's burst that nothing asked for quiet holds no ancestor; the same burst
            // asked for quiet does.
            let topo = |opened: Option<WindowOpening>| {
                let mut tree = Tree::default();
                let mut profiles = ProfileMap::default();
                let fs_root = tree.ensure_root();
                let root = child(&mut tree, fs_root, "root", ResourceKind::Dir);
                let c = child(&mut tree, root, "c", ResourceKind::Dir);
                let root_profile =
                    attach_idle(&mut tree, &mut profiles, root, SubtreeScan::builder());
                let _ = attach_active(&mut tree, &mut profiles, c, SubtreeScan::builder(), opened);
                held(&tree, &profiles, root_profile)
            };
            assert!(!topo(None), "a cold descendant holds no one");
            assert!(topo(Some(asked())), "the same descendant asked for quiet holds its ancestor");
        }

        /// A holder's own name is read as the kind it holds, and a hop's as a directory: the watch
        /// of `*.rs` at `/p` is held by a run on a file at `x.rs`, and by one at `m/x.txt` through
        /// the watch at `m`, which it passes as a directory, and not by one at `x.txt`.
        #[test]
        fn a_file_holder_is_read_as_a_file_and_a_hop_as_a_directory() {
            let mut tree = Tree::default();
            let mut profiles = ProfileMap::default();
            let fs_root = tree.ensure_root();
            let p = child(&mut tree, fs_root, "p", ResourceKind::Dir);
            let m = child(&mut tree, p, "m", ResourceKind::Dir);
            let rust = attach_idle(
                &mut tree,
                &mut profiles,
                p,
                SubtreeScan::builder().pattern(glob("*.rs")),
            );
            let _ = attach_idle(&mut tree, &mut profiles, m, SubtreeScan::builder());
            let [_, rs, m_txt] = [(p, "x.txt"), (p, "x.rs"), (m, "x.txt")].map(|(parent, name)| {
                let file = child(&mut tree, parent, name, ResourceKind::File);
                attach_active(&mut tree, &mut profiles, file, SubtreeScan::builder(), Some(asked()))
            });
            let rust = profiles.get(rust).expect("an attached watch");
            let holders: Vec<ProfileId> =
                holding_descendants(&tree, &profiles, rust, ScanPath::default()).collect();
            assert_eq!(holders, [rs, m_txt], "`*.rs` refuses `x.txt`, and passes `m`");
        }
    }
}
