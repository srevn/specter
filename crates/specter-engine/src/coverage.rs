//! What holds a draining watch's run back.
//!
//! [`holding_descendants`] is the pure query answering, fresh at each consult point, "which watches
//! below this one, holding their covering ancestors, have it on their chain?" ([`chain_reaches`]),
//! and [`holding_runs`] its sibling over the runs kept past their watches — whether either has a
//! first ([`is_held`]) is the condition a `Draining` burst is released on.
//!
//! A chain is read off what each watch's scan takes: [`covers`] folds the scope predicate over the
//! names from an anchor down to a place — [`specter_core::ScanConfig::accepts`] at each, the single
//! source of the predicate, shared with the walker.
//!
//! One consult is hot, which is why every entry point threads a caller-owned [`ScanPath`] scratch
//! instead of allocating per call: the per-fire Draining gate (`Engine::fire` consults [`is_held`]
//! of each run a conclusion owes, its deadline not reached, where the sweep asks it of the draining
//! watches alone). Engine callers pass `Engine.coverage_scratch`, but a watch's account, which holds
//! the engine shared and is not hot, a fresh one ([`crate::WatchAccount::state`]); tests hold a
//! local. The same economy drives the climb: it collects the names above a place once and asks each
//! watch it passes of the names below that one's anchor, rather than walking from the place to each
//! anchor again.

use crate::tree::Tree;
use crate::watch::{OrphanRun, Watch, Watches};
use smallvec::SmallVec;
use specter_core::{ResourceId, ResourceKind, ScanConfig, ScanPath, WatchId};
use std::borrow::BorrowMut;

/// Whether `scan_config` takes the entry `names` lead to from its anchor, read as `target_kind`:
/// neither it nor a name on the way is refused. `names` come target first, the order an upward Tree
/// walk collects them, and the fold reads them reversed.
///
/// Each name is read through [`ScanConfig::accepts`] at its path from the anchor: those above the
/// target as [`ResourceKind::Dir`] (a non-Dir parent has no children), the target's own, `names[0]`,
/// as `target_kind`.
///
/// The walker reads its entries through the same predicate, so pattern, exclude, depth and hidden
/// semantics co-evolve across the two. They agree only because both measure from the same origin:
/// this builds each name's path from the anchor, and the walker measures every dirent from the anchor
/// its request ships, [`specter_core::ProbeRequest::anchor_path`]. A walker measuring from a deeper
/// recursion root would silently diverge here.
fn covers(
    scan_config: &ScanConfig, names: &[&str], target_kind: ResourceKind, scratch: &mut ScanPath,
) -> bool {
    // One incremental build into the caller-owned `scratch`, its capacity retained across calls: a
    // refusal midway leaves it dirty, and the next call clears it.
    scratch.clear();
    names.iter().enumerate().rev().all(|(index, name)| {
        scratch.push(name);
        let kind = if index == 0 { target_kind } else { ResourceKind::Dir };
        scan_config.accepts(scratch, kind)
    })
}

/// Each watch anchored strictly below `ancestor` that holds its covering ancestors
/// ([`crate::watch::WatchState::holds_ancestors_as`]) **and** has `ancestor` on its chain
/// ([`chain_reaches`]): what holds `ancestor`'s fire back. `scratch` is the caller's, borrowed where
/// it keeps one, or owned by the iterator.
///
/// A derived, never-cached query over the chain — **not** the raw Tree subtree and **not** whether
/// `ancestor` covers a holder directly (a cover is not transitive: an intermediate broader watch
/// keeps a deeper one on `ancestor`'s chain even where `ancestor`'s own `max_depth`/`pattern` would
/// exclude it). Evaluated fresh at each consult point, never accumulated, so no mid-burst topology
/// move can desynchronise it.
///
/// **Watch-major scan, never subtree-major** (`O(watches × depth)`, not `O(covered slots)`): this
/// consult is hot, and a walk of the Tree's subtree would visit every covered Resource slot beneath
/// the anchor (under a mask that hears files, every covered *file* slot) even where no watch sits
/// below.
pub(crate) fn holding_descendants<'a>(
    tree: &'a Tree, watches: &'a Watches, ancestor: &'a Watch,
    mut scratch: impl BorrowMut<ScanPath>,
) -> impl Iterator<Item = (WatchId, &'a Watch)> {
    watches.iter().filter(move |(_, watch)| {
        // The hold first; then strict descendancy by parent pointers alone — `Tree::ancestors` starts
        // above the watch's own anchor, so `ancestor` and its co-anchors fail it — which spares a
        // holder outside `ancestor`'s tree the climb's scans; and only then the climb, the costliest
        // term, from the anchor as its watch holds it.
        watch.state.holds_ancestors_as().is_some_and(|kind| {
            tree.ancestors(watch.seat.anchor).any(|above| above == ancestor.seat.anchor)
                && chain_reaches(
                    tree,
                    watches,
                    watch.seat.anchor,
                    kind,
                    ancestor,
                    scratch.borrow_mut(),
                )
        })
    })
}

/// Each run kept past its watch that holds `ancestor`'s fire back: one of `ancestor`'s name, wherever
/// it stands, for one watch's commands never run two at once; or one that holds it as its watch's
/// burst did, standing strictly below `ancestor`, as the kind its watch held of its anchor, with
/// `ancestor` on its chain ([`chain_reaches`]). A run that is both is one holder. `scratch` is as
/// [`holding_descendants`]' is.
pub(crate) fn holding_runs<'a>(
    tree: &'a Tree, watches: &'a Watches, ancestor: &'a Watch,
    mut scratch: impl BorrowMut<ScanPath>,
) -> impl Iterator<Item = &'a OrphanRun> {
    watches.orphan_runs().filter(move |run| {
        if run.watch.name == ancestor.seat.name {
            return true;
        }
        tree.ancestors(run.anchor).any(|above| above == ancestor.seat.anchor)
            && chain_reaches(tree, watches, run.anchor, run.kind, ancestor, scratch.borrow_mut())
    })
}

/// Whether anything holds `ancestor`'s fire back: a watch below it ([`holding_descendants`]), or a
/// run kept past one or past a watch of its name ([`holding_runs`]). A `Draining` burst is released
/// once it goes false.
pub(crate) fn is_held(
    tree: &Tree, watches: &Watches, ancestor: &Watch, scratch: &mut ScanPath,
) -> bool {
    holding_descendants(tree, watches, ancestor, &mut *scratch).next().is_some()
        || holding_runs(tree, watches, ancestor, scratch).next().is_some()
}

/// Whether `ancestor` is on the chain of a holder that stands at `anchor`, which it holds as `kind`:
/// the holder's place. The chain is each watch whose scan covers that place ([`covers`]), and, in
/// turn, each whose scan covers, as a directory, the anchor of a watch on the chain. A directory a
/// scan takes and does not read into is covered too, so the hold passes through a dynamic watch to
/// the matches on its termini, and through a watch that lists a nested anchor alone.
fn chain_reaches(
    tree: &Tree, watches: &Watches, anchor: ResourceId, mut kind: ResourceKind, ancestor: &Watch,
    scratch: &mut ScanPath,
) -> bool {
    // A slot at a time. The nearest slot above at which a watch anchored there covers the place the
    // climb last started from is a hop, and the climb starts again from it; `ancestor` answers for
    // itself at its own anchor. That is the whole chain because `covers` reads each name above its
    // target as a directory: a scan that covers a place covers each slot on the way down to it, so
    // a watch on the chain covers each place the climb starts from below its anchor.
    let mut names: SmallVec<[&str; 8]> = SmallVec::new();
    let mut current = anchor;
    loop {
        // Past the root, `ancestor` is anchored nowhere above. A live slot always carries its
        // segment: `None` means `current` went stale, which a `&Tree` walk cannot produce, and no
        // scan above could be asked across the gap anyway.
        let (Some(above), Some(name)) = (tree.parent(current), tree.name(current)) else {
            return false;
        };
        names.push(name);
        if above == ancestor.seat.anchor {
            return covers(&ancestor.seat.scan_config, &names, kind, scratch);
        }
        // A watch that waits for its anchor makes a hop too: its scan says where its tree would
        // reach.
        if watches
            .anchored_at(tree, above)
            .any(|(_, anchored)| covers(&anchored.seat.scan_config, &names, kind, scratch))
        {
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
    use crate::Engine;
    use crate::testkit::{Harness, anchor_request};
    use specter_core::{GlobPattern, SubtreeScan, SubtreeScanBuilder, WatchRequest};
    use std::num::NonZeroU32;

    fn glob(source: &str) -> GlobPattern {
        GlobPattern::compile(source).expect("test glob compiles")
    }

    /// `requests`' watches over a disk holding `paths`, each read, and at rest.
    fn at_rest<const N: usize, const M: usize>(
        paths: [&str; N], requests: [WatchRequest; M],
    ) -> Harness {
        let mut harness = Harness::new(paths);
        for request in requests {
            let name = request.name.clone();
            harness.attach(request);
            harness.read(&name);
        }
        harness
    }

    /// The fold's rules over values: a scan and the names below an anchor, with no `Tree` and no
    /// `Watch`. A scope predicate's own arms are `core/scan.rs`'s grid's.
    mod covers {
        use super::*;
        use specter_core::PatternSpec;

        /// Whether `scan_config` covers the entry of `kind` at `relative` below its anchor, its names
        /// handed as an ascent collects them: the target's first.
        fn covers(scan_config: &ScanConfig, relative: &str, kind: ResourceKind) -> bool {
            let names: SmallVec<[&str; 8]> = relative.rsplit('/').collect();
            super::covers(scan_config, &names, kind, &mut ScanPath::default())
        }

        /// The scan `builder` builds.
        fn subtree(builder: SubtreeScanBuilder) -> ScanConfig {
            builder.build().into()
        }

        /// The scan that walks the chain `pattern` matches below its prefix.
        fn chain(pattern: &str) -> ScanConfig {
            ScanConfig::MatchChain(PatternSpec::parse(pattern).expect("test pattern parses").chain)
        }

        /// Every name from the anchor down is read, so an exclude of a directory, or a hidden name,
        /// holds for all that lies under it — and past a name it admits.
        #[test]
        fn a_name_refused_above_the_target_refuses_it() {
            let without_a = subtree(SubtreeScan::builder().exclude(glob("a")));
            assert!(!covers(&without_a, "a/b.rs", ResourceKind::File));
            assert!(covers(&without_a, "b/a.rs", ResourceKind::File));

            let visible = subtree(SubtreeScan::builder());
            assert!(!covers(&visible, ".hidden/leaf.rs", ResourceKind::File));
            assert!(!covers(&visible, "src/.secret", ResourceKind::Dir));
            assert!(covers(&visible, "src/leaf.rs", ResourceKind::File));
        }

        /// A name above the target is read as a directory and the target as its own kind: a file
        /// pattern passes the directories a file lies under, and a chain's file terminus the
        /// positions above it.
        #[test]
        fn a_name_above_the_target_is_read_as_a_directory() {
            let sources = subtree(SubtreeScan::builder().pattern(glob("src/**/*.rs")));
            assert!(covers(&sources, "src/lib.rs", ResourceKind::File));
            assert!(
                !covers(&sources, "lib.rs", ResourceKind::File),
                "the pattern reads a file's whole path",
            );

            let rust = subtree(SubtreeScan::builder().pattern(glob("*.rs")));
            assert!(
                covers(&rust, "src/foo/deeper.rs", ResourceKind::File),
                "the glob's `*` crosses a `/`",
            );

            let logs = chain("/srv/*/*.log");
            assert!(covers(&logs, "app1/x.log", ResourceKind::File));
            assert!(!covers(&logs, "app1/x.txt", ResourceKind::File));
        }

        /// The names are read from the anchor down: each prefix is the path from the anchor, as an
        /// exclude and a chain's positions match it.
        #[test]
        fn the_names_are_read_from_the_anchor_down() {
            let under_target = subtree(SubtreeScan::builder().exclude(glob("target/**")));
            assert!(
                covers(&under_target, "target", ResourceKind::Dir),
                "`target/**` matches what lies under `target`, not `target` itself",
            );
            assert!(!covers(&under_target, "target/foo", ResourceKind::Dir));

            let logs = chain("/srv/*/data/*/log");
            assert!(covers(&logs, "app1/data/box1/log", ResourceKind::Dir));
            assert!(!covers(&logs, "app1/etc", ResourceKind::Dir));
        }

        /// A directory at which a scan stops is covered, and what lies under it is not: at the bound
        /// of its depth, and at a chain's terminus, below which a minted watch owns all.
        #[test]
        fn a_directory_a_scan_stops_at_is_covered_and_nothing_below_it() {
            let one_deep = subtree(SubtreeScan::builder().max_depth(NonZeroU32::new(1)));
            assert!(covers(&one_deep, "sub", ResourceKind::Dir));
            assert!(!covers(&one_deep, "sub/deep", ResourceKind::Dir));

            let logs = chain("/srv/*/log");
            assert!(covers(&logs, "app1/log", ResourceKind::Dir));
            assert!(!covers(&logs, "app1/log/below", ResourceKind::Dir));
        }
    }

    /// The climb's rules over a place and the watches filed above it.
    mod chain_reaches {
        use super::*;
        use specter_core::AttachPath;

        /// The number of the watch `name` on `path`, attached to read its tree under `scan`: the
        /// climb reads a watch's place and its scan, and nothing it holds.
        fn attach(
            tree: &mut Tree, watches: &mut Watches, name: &str, path: &str, scan: SubtreeScan,
        ) -> WatchId {
            watches.attach(tree, &WatchRequest { scan, ..anchor_request(name, path) }).0
        }

        /// Whether the watch `ancestor` is on the chain of a holder of the directory `path`.
        fn reaches(tree: &mut Tree, watches: &Watches, path: &str, ancestor: WatchId) -> bool {
            let anchor = tree.ensure_path(&AttachPath::parse(path).expect("a test path"));
            let ancestor = watches.get(ancestor).expect("an attached watch");
            let mut scratch = ScanPath::default();
            chain_reaches(tree, watches, anchor, ResourceKind::Dir, ancestor, &mut scratch)
        }

        /// The climb starts above the holder's slot, so a watch anchored there is not reached, and
        /// ends at the root, so neither is a watch beside the holder's path.
        #[test]
        fn a_watch_not_anchored_above_the_holder_is_not_reached() {
            let mut tree = Tree::default();
            let mut watches = Watches::default();
            let [at_root, at_a, at_b] = ["/root", "/root/a", "/root/b"].map(|path| {
                attach(&mut tree, &mut watches, path, path, SubtreeScan::builder().build())
            });
            assert!(reaches(&mut tree, &watches, "/root/a", at_root));
            assert!(!reaches(&mut tree, &watches, "/root/a", at_a), "the holder's own slot");
            assert!(!reaches(&mut tree, &watches, "/root/a", at_b), "a slot beside its path");
        }

        /// A slot no watch is anchored at is passed and its name kept, and a watch answers for itself
        /// beside one that covers: of the two at `/root`, the unbounded one covers `b` two names
        /// below it, and the one a level deep does not.
        #[test]
        fn a_watch_is_reached_by_the_names_down_to_the_holder() {
            let mut tree = Tree::default();
            let mut watches = Watches::default();
            let [unbounded, one_level] = [("unbounded", None), ("one_level", NonZeroU32::new(1))]
                .map(|(name, max_depth)| {
                    let scan = SubtreeScan::builder().max_depth(max_depth).build();
                    attach(&mut tree, &mut watches, name, "/root", scan)
                });
            assert!(reaches(&mut tree, &watches, "/root/a/b", unbounded));
            assert!(!reaches(&mut tree, &watches, "/root/a/b", one_level));
        }

        /// The climb hands the fold its names from the ancestor down: a watch whose scan excludes
        /// `b` reaches the holder at `a/b`, and not the one at `b/a`.
        #[test]
        fn the_names_are_read_from_the_ancestor_down() {
            let mut tree = Tree::default();
            let mut watches = Watches::default();
            let scan = SubtreeScan::builder().exclude(glob("b")).build();
            let without_b = attach(&mut tree, &mut watches, "without_b", "/root", scan);
            assert!(
                reaches(&mut tree, &watches, "/root/a/b", without_b),
                "`a/b` passes an exclude of `b`"
            );
            assert!(
                !reaches(&mut tree, &watches, "/root/b/a", without_b),
                "`b/a` lies under the excluded `b`"
            );
        }

        /// Each watch at a slot whose scan covers the holder is reached, whatever its number.
        #[test]
        fn each_watch_that_covers_at_a_slot_is_reached() {
            let mut tree = Tree::default();
            let mut watches = Watches::default();
            let at_root = ["first", "second"].map(|name| {
                attach(&mut tree, &mut watches, name, "/root", SubtreeScan::builder().build())
            });
            for watch in at_root {
                assert!(reaches(&mut tree, &watches, "/root/leaf", watch), "{watch:?}");
            }
        }
    }

    /// Which watches hold another's run back, read off an engine each cell drives: the watches above
    /// hear nothing, so what is said to a nested one asks no burst of theirs for quiet.
    mod holding_descendants {
        use super::*;
        use specter_core::ClassSet;

        /// The fixtures' watch `name` on `anchor`, hearing `events`.
        fn request(name: &str, anchor: &str, events: ClassSet) -> WatchRequest {
            WatchRequest { events, ..anchor_request(name, anchor) }
        }

        /// The watches that hold `ancestor`'s run back, as the query yields them.
        fn holders<'h>(harness: &'h Harness, ancestor: &str) -> Vec<&'h str> {
            let Engine { tree, watches, .. } = harness.engine();
            let ancestor = watches.get(harness.watch(ancestor).id()).expect("attached");
            holding_descendants(tree, watches, ancestor, ScanPath::default())
                .map(|(_, holder)| &*holder.seat.name)
                .collect()
        }

        /// A watch holds those its chain runs through, and not each its place lies under. `a` and
        /// `mid` list their anchors' entries alone, so `deep`, two names below `a`, holds it through
        /// the watch on `mid`, and does not before that one is there.
        #[test]
        fn follows_transitive_chain_not_subtree() {
            let [a, mid] = [("a", "/a"), ("mid", "/a/mid")].map(|(name, anchor)| {
                let scan = SubtreeScan::builder().max_depth(NonZeroU32::new(1)).build();
                WatchRequest { scan, ..anchor_request(name, anchor) }
            });
            let deep = request("deep", "/a/mid/deep", ClassSet::STRUCTURE);
            let mut harness = at_rest(["/a/mid/deep/"], [a, deep]);
            harness.edit(|disk| disk.create("/a/mid/deep/made"));
            assert!(holders(&harness, "a").is_empty(), "`a` does not cover it");

            harness.attach(mid);

            assert_eq!(holders(&harness, "a"), ["deep"]);
        }

        /// A watch holds those above its anchor, and none beside it there.
        #[test]
        fn excludes_co_anchor_watch() {
            let above = anchor_request("above", "/p");
            let beside = anchor_request("beside", "/p/root");
            let holder = request("holder", "/p/root", ClassSet::STRUCTURE);
            let mut harness = at_rest(["/p/root/"], [above, beside, holder]);

            harness.edit(|disk| disk.create("/p/root/made"));

            assert_eq!(holders(&harness, "above"), ["holder"]);
            assert!(holders(&harness, "beside").is_empty(), "a co-anchor is not a descendant");
        }

        /// Each watch that holds is yielded, in the registry's order, and one at rest beside them
        /// is not.
        #[test]
        fn yields_each_holder_among_idle_siblings() {
            let [c1, c2, c3] = ["c1", "c2", "c3"]
                .map(|name| request(name, &format!("/root/{name}"), ClassSet::STRUCTURE));
            let mut harness = at_rest(
                ["/root/c1/", "/root/c2/", "/root/c3/"],
                [anchor_request("root", "/root"), c1, c2, c3],
            );
            assert!(holders(&harness, "root").is_empty(), "each at rest");

            harness.edit(|disk| {
                for made in ["/root/c2/made", "/root/c3/made"] {
                    disk.create(made);
                }
            });

            assert_eq!(holders(&harness, "root"), ["c2", "c3"]);
        }

        /// A watch's first read, which nothing asks for quiet, holds no one; the same burst, asked
        /// for quiet as that read is in flight, does.
        #[test]
        fn false_for_a_cold_descendant() {
            let mut harness = at_rest(["/root/c/"], [anchor_request("root", "/root")]);
            harness.attach(request("c", "/root/c", ClassSet::STRUCTURE));
            assert!(harness.watch("c").is_probing(), "fixture: its first read");
            assert!(holders(&harness, "root").is_empty(), "a cold descendant holds no one");

            harness.edit(|disk| disk.create("/root/c/made"));

            assert_eq!(holders(&harness, "root"), ["c"]);
        }

        /// A holder's own name is read as the kind it holds, and a hop's as a directory: the watch
        /// of `*.rs` at `/p` is held by one on the file `x.rs`, and by one on `m/x.txt` through the
        /// watch at `m`, which it passes as a directory, and not by one on `x.txt`.
        #[test]
        fn a_file_holder_is_read_as_a_file_and_a_hop_as_a_directory() {
            let scan = SubtreeScan::builder().pattern(glob("*.rs")).build();
            let rust = WatchRequest { scan, ..anchor_request("rust", "/p") };
            let files = ["/p/x.txt", "/p/x.rs", "/p/m/x.txt"];
            let [txt, rs, m_txt] = files.map(|file| request(file, file, ClassSet::CONTENT));
            let mut harness = at_rest(files, [rust, anchor_request("m", "/p/m"), txt, rs, m_txt]);

            harness.edit(|disk| {
                for file in files {
                    disk.write(file, 1);
                }
            });

            assert_eq!(
                holders(&harness, "rust"),
                ["/p/x.rs", "/p/m/x.txt"],
                "`*.rs` refuses `x.txt`, and passes `m`"
            );
        }
    }
}
