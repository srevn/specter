//! What holds a watch's run back: the watches below it whose bursts run a command, or may, and the
//! runs kept past a watch.
//!
//! It is asked of the live Tree and the registry at each consult and kept nowhere, so no watch that
//! comes or goes inside a burst can leave it false. Whom a holder holds is read off what each watch's
//! scan takes, and off no view: a name missing from a view is gone, by the very command the watch
//! above waits for, or left out, and the view does not say which.

use crate::Engine;
use crate::watch::Watch;
use specter_core::{Holder, ResourceId, ResourceKind, ScanConfig, ScanPath};

impl Engine {
    /// Whether anything holds `ancestor`'s run back ([`Self::holders`]).
    #[must_use]
    pub(crate) fn holds_back(&self, ancestor: &Watch) -> bool {
        self.holders(ancestor).next().is_some()
    }

    /// What holds `ancestor`'s run back, one name a holder:
    ///
    /// - a watch whose burst runs a command, or may
    ///   ([`crate::watch::WatchState::holds_ancestors_as`]), with `ancestor` on its chain
    ///   ([`Self::chain_reaches`]);
    /// - a run kept past its watch, with `ancestor` on its chain, or of `ancestor`'s own name
    ///   wherever it stands, for one watch's commands never run two at once.
    ///
    /// It reads every watch, and not every slot below `ancestor`: each run owed asks it
    /// ([`Self::fire`]), and a tree whose files are watched has a slot for each, few of them a
    /// watch's anchor.
    pub(crate) fn holders(&self, ancestor: &Watch) -> impl Iterator<Item = Holder> {
        let watches = self
            .watches
            .iter()
            .filter(move |(_, watch)| {
                watch
                    .state
                    .holds_ancestors_as()
                    .is_some_and(|kind| self.chain_reaches(ancestor, watch.seat.anchor, kind))
            })
            .map(|(_, watch)| Holder::Watch(watch.seat.name.clone()));
        let runs = self
            .watches
            .orphan_runs()
            .filter(move |(_, run)| {
                run.name == ancestor.seat.name || self.chain_reaches(ancestor, run.anchor, run.kind)
            })
            .map(|(_, run)| Holder::Removed(run.name.clone()));
        watches.chain(runs)
    }

    /// Whether `ancestor` is on the chain of a holder at `place`, which it holds as `kind`: each
    /// watch whose scan takes that place ([`takes`]), and, in turn, each whose scan takes, as a
    /// directory, the anchor of a watch on the chain. So `ancestor` is held from a place its own
    /// scan leaves out too, where a watch between the two takes that place, as a dynamic watch takes
    /// each match's.
    fn chain_reaches(&self, ancestor: &Watch, place: ResourceId, mut kind: ResourceKind) -> bool {
        // A place outside `ancestor`'s tree costs no scan.
        let Some(names) = self.tree.names_between(ancestor.seat.anchor, place) else {
            return false;
        };
        // Up from the place, each directory between the two beside how many names it lies below
        // `ancestor`. One at which a watch is anchored that takes what the climb last started from
        // is a hop, and the climb starts again from it; `ancestor` answers last, for itself. That
        // is the whole chain because a scan that takes a place takes each directory on the way down
        // to it: a watch on the chain takes whatever the climb starts from below its anchor.
        let mut names = &names[..];
        for (depth, dir) in (1..names.len()).rev().zip(self.tree.ancestors(place)) {
            // One that waits for its anchor makes a hop too: its scan says where its tree would
            // reach.
            if self
                .watches
                .anchored_at(&self.tree, dir)
                .any(|(_, watch)| takes(&watch.seat.scan_config, &names[depth..], kind))
            {
                // It has a slot below it, so it is a directory, whatever is anchored there.
                (names, kind) = (&names[..depth], ResourceKind::Dir);
            }
        }
        takes(&ancestor.seat.scan_config, names, kind)
    }
}

/// Whether `scan_config` takes the entry of `kind` that `names` lead to from its anchor: it accepts
/// each, down from there, at its path ([`ScanConfig::accepts`]), the entry's own as `kind` and one
/// above it as a directory, which alone has entries. No name leads to the anchor, which is no entry
/// of its own tree: a watch holds back neither itself nor one beside it.
///
/// A walk lists by the same predicate, and the two agree because both measure a path from the anchor
/// ([`specter_core::ProbeRequest::anchor_path`]). But what lies in a volume mounted on the way is
/// taken here, which a subtree's walk does not enter: no name says where a volume begins, and a watch
/// in one holds those outside it back.
fn takes(scan_config: &ScanConfig, names: &[&str], kind: ResourceKind) -> bool {
    let Some((name, above)) = names.split_last() else {
        return false;
    };
    let mut path = ScanPath::default();
    above.iter().map(|dir| (dir, ResourceKind::Dir)).chain([(name, kind)]).all(|(name, kind)| {
        path.push(name);
        scan_config.accepts(&path, kind)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{Harness, anchor_request, one_level};
    use specter_core::testkit::globs;
    use specter_core::{SubtreeScan, WatchRequest};
    use std::num::NonZeroU32;

    /// The fold's rules over values: a scan and the names below an anchor, with no `Tree` and no
    /// `Watch`. A scope predicate's own arms are `core/scan.rs`'s grid's.
    mod takes {
        use super::*;
        use specter_core::PatternSpec;

        /// Whether `scan_config` takes the entry of `kind` at `relative` below its anchor.
        fn takes(scan_config: &ScanConfig, relative: &str, kind: ResourceKind) -> bool {
            super::takes(scan_config, &relative.split('/').collect::<Vec<_>>(), kind)
        }

        /// The scan that walks the chain `pattern` matches below its prefix.
        fn chain(pattern: &str) -> ScanConfig {
            ScanConfig::MatchChain(PatternSpec::parse(pattern).expect("test pattern parses").chain)
        }

        /// Every name from the anchor down is read, so an exclude of a directory, or a hidden name,
        /// holds for all that lies under it — and past a name it admits.
        #[test]
        fn a_name_refused_above_the_entry_refuses_it() {
            let without_a = ScanConfig::Subtree(SubtreeScan {
                exclude: globs(["a"]),
                ..SubtreeScan::default()
            });
            assert!(!takes(&without_a, "a/b.rs", ResourceKind::File));
            assert!(takes(&without_a, "b/a.rs", ResourceKind::File));

            let visible = ScanConfig::Subtree(SubtreeScan::default());
            assert!(!takes(&visible, ".hidden/leaf.rs", ResourceKind::File));
            assert!(!takes(&visible, "src/.secret", ResourceKind::Dir));
            assert!(takes(&visible, "src/leaf.rs", ResourceKind::File));
        }

        /// A name above the entry is read as a directory and the entry's own as its kind: an
        /// `include` passes the directories a file lies under, and a chain's file terminus the
        /// positions above it.
        #[test]
        fn a_name_above_the_entry_is_read_as_a_directory() {
            let sources = ScanConfig::Subtree(SubtreeScan {
                include: globs(["src/**/*.rs"]),
                ..SubtreeScan::default()
            });
            assert!(takes(&sources, "src/lib.rs", ResourceKind::File));
            assert!(
                !takes(&sources, "lib.rs", ResourceKind::File),
                "the glob reads a file's whole path",
            );

            let rust = ScanConfig::Subtree(SubtreeScan {
                include: globs(["*.rs"]),
                ..SubtreeScan::default()
            });
            assert!(
                takes(&rust, "src/foo/deeper.rs", ResourceKind::File),
                "the glob's `*` crosses a `/`",
            );

            let logs = chain("/srv/*/*.log");
            assert!(takes(&logs, "app1/x.log", ResourceKind::File));
            assert!(!takes(&logs, "app1/x.txt", ResourceKind::File));
        }

        /// The names are read from the anchor down: each prefix is the path from the anchor, as an
        /// exclude and a chain's positions match it.
        #[test]
        fn the_names_are_read_from_the_anchor_down() {
            let under_target = ScanConfig::Subtree(SubtreeScan {
                exclude: globs(["target/**"]),
                ..SubtreeScan::default()
            });
            assert!(
                takes(&under_target, "target", ResourceKind::Dir),
                "`target/**` matches what lies under `target`, not `target` itself",
            );
            assert!(!takes(&under_target, "target/foo", ResourceKind::Dir));

            let logs = chain("/srv/*/data/*/log");
            assert!(takes(&logs, "app1/data/box1/log", ResourceKind::Dir));
            assert!(!takes(&logs, "app1/etc", ResourceKind::Dir));
        }

        /// A directory at which a scan stops is taken, and what lies under it is not: at the bound
        /// of its depth, and at a chain's terminus, below which the match's watch owns all.
        #[test]
        fn a_directory_a_scan_stops_at_is_taken_and_nothing_below_it() {
            let one_deep = ScanConfig::Subtree(SubtreeScan {
                max_depth: NonZeroU32::new(1),
                ..SubtreeScan::default()
            });
            assert!(takes(&one_deep, "sub", ResourceKind::Dir));
            assert!(!takes(&one_deep, "sub/deep", ResourceKind::Dir));

            let logs = chain("/srv/*/log");
            assert!(takes(&logs, "app1/log", ResourceKind::Dir));
            assert!(!takes(&logs, "app1/log/below", ResourceKind::Dir));
        }
    }

    /// The climb's rules over a place and the watches filed above it.
    mod chain_reaches {
        use super::*;
        use specter_core::testkit::wanted_watch;
        use specter_core::{AttachPath, WatchId};

        /// The number of the watch `name` on `path`, attached to read its tree under `scan`: the
        /// climb reads a watch's place and its scan, and nothing it holds.
        fn attach(engine: &mut Engine, name: &str, path: &str, scan: SubtreeScan) -> WatchId {
            let Engine { tree, watches, .. } = engine;
            watches.attach(tree, &wanted_watch(WatchRequest { scan, ..anchor_request(name, path) }))
        }

        /// Whether the watch `ancestor` is on the chain of a holder of the directory `path`.
        fn reaches(engine: &mut Engine, path: &str, ancestor: WatchId) -> bool {
            let place = engine.tree.ensure_path(&AttachPath::parse(path).expect("a test path"));
            let ancestor = engine.watches.get(ancestor).expect("an attached watch");
            engine.chain_reaches(ancestor, place, ResourceKind::Dir)
        }

        /// The climb starts above the holder's slot, so a watch anchored there is not reached, and
        /// ends at the root, so neither is a watch beside the holder's path.
        #[test]
        fn a_watch_not_anchored_above_the_holder_is_not_reached() {
            let mut engine = Engine::new();
            let [at_root, at_a, at_b] = ["/root", "/root/a", "/root/b"]
                .map(|path| attach(&mut engine, path, path, SubtreeScan::default()));
            assert!(reaches(&mut engine, "/root/a", at_root));
            assert!(!reaches(&mut engine, "/root/a", at_a), "the holder's own slot");
            assert!(!reaches(&mut engine, "/root/a", at_b), "a slot beside its path");
        }

        /// A slot no watch is anchored at is passed and its name kept, and a watch answers for itself
        /// beside one that takes the place: of the two at `/root`, the unbounded one takes `b` two
        /// names below it, and the one a level deep does not.
        #[test]
        fn a_watch_is_reached_by_the_names_down_to_the_holder() {
            let mut engine = Engine::new();
            let [unbounded, one_level] = [("unbounded", None), ("one_level", NonZeroU32::new(1))]
                .map(|(name, max_depth)| {
                    let scan = SubtreeScan { max_depth, ..SubtreeScan::default() };
                    attach(&mut engine, name, "/root", scan)
                });
            assert!(reaches(&mut engine, "/root/a/b", unbounded));
            assert!(!reaches(&mut engine, "/root/a/b", one_level));
        }

        /// Any watch anchored at a slot makes it a hop: of the two at `/root/mid`, the first lists
        /// one level and does not take `b`, two names below it, and the second takes it.
        #[test]
        fn each_watch_at_a_slot_is_asked_for_the_hop() {
            let mut engine = Engine::new();
            let outer = attach(&mut engine, "outer", "/root", one_level());
            attach(&mut engine, "first", "/root/mid", one_level());
            assert!(!reaches(&mut engine, "/root/mid/a/b", outer), "`first` does not take it");
            attach(&mut engine, "second", "/root/mid", SubtreeScan::default());
            assert!(reaches(&mut engine, "/root/mid/a/b", outer));
        }
    }

    /// Which watches hold another's run back, read off an engine each cell drives: the watches above
    /// hear nothing, so what is said to a nested one asks no burst of theirs for quiet.
    mod holders {
        use super::*;
        use specter_core::ClassSet;
        use specter_core::testkit::watch_name;

        /// The fixtures' watch `name` on `anchor`, hearing `events`.
        fn request(name: &str, anchor: &str, events: ClassSet) -> WatchRequest {
            WatchRequest { events, ..anchor_request(name, anchor) }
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

        /// What holds `ancestor`'s run back, as the query yields it.
        fn holders(harness: &Harness, ancestor: &str) -> Vec<Holder> {
            let engine = harness.engine();
            let ancestor = engine.watches.get(harness.watch(ancestor).id()).expect("attached");
            engine.holders(ancestor).collect()
        }

        /// The watch `name`, as a holder.
        fn watch(name: &str) -> Holder {
            Holder::Watch(watch_name(name))
        }

        /// A watch holds those its chain runs through, and not each its place lies under. The three
        /// above `deep` list their anchors' entries alone, so it holds `a` from watch to watch,
        /// through `low` and through `mid`, and does not before `low` is there.
        #[test]
        fn follows_transitive_chain_not_subtree() {
            let above = [("a", "/a"), ("mid", "/a/mid"), ("low", "/a/mid/low")];
            let [a, mid, low] = above.map(|(name, anchor)| WatchRequest {
                scan: one_level(),
                ..anchor_request(name, anchor)
            });
            let deep = request("deep", "/a/mid/low/deep", ClassSet::STRUCTURE);
            let mut harness = at_rest(["/a/mid/low/deep/"], [a, mid, deep]);
            harness.edit(|disk| disk.create("/a/mid/low/deep/made"));
            assert_eq!(holders(&harness, "a"), [], "neither `a` nor `mid` takes it");

            harness.attach(low);

            assert_eq!(holders(&harness, "a"), [watch("deep")]);
        }

        /// A watch holds those above its anchor, and none beside it there.
        #[test]
        fn excludes_co_anchor_watch() {
            let above = anchor_request("above", "/p");
            let beside = anchor_request("beside", "/p/root");
            let holder = request("holder", "/p/root", ClassSet::STRUCTURE);
            let mut harness = at_rest(["/p/root/"], [above, beside, holder]);

            harness.edit(|disk| disk.create("/p/root/made"));

            assert_eq!(holders(&harness, "above"), [watch("holder")]);
            assert_eq!(holders(&harness, "beside"), [], "a co-anchor is not a descendant");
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
            assert_eq!(holders(&harness, "root"), [], "each at rest");

            harness.edit(|disk| {
                for made in ["/root/c2/made", "/root/c3/made"] {
                    disk.create(made);
                }
            });

            assert_eq!(holders(&harness, "root"), ["c2", "c3"].map(watch));
        }

        /// A watch's first read, which nothing asks for quiet, holds no one; the same burst, asked
        /// for quiet as that read is in flight, does.
        #[test]
        fn a_first_read_holds_no_one_until_it_is_asked_for_quiet() {
            let mut harness = at_rest(["/root/c/"], [anchor_request("root", "/root")]);
            harness.attach(request("c", "/root/c", ClassSet::STRUCTURE));
            assert!(harness.watch("c").is_probing(), "fixture: its first read");
            assert_eq!(holders(&harness, "root"), [], "it may run nothing");

            harness.edit(|disk| disk.create("/root/c/made"));

            assert_eq!(holders(&harness, "root"), [watch("c")]);
        }

        /// A holder's own name is read as the kind it holds, and a hop's as a directory: the watch
        /// of `*.rs` at `/p` is held by one on the file `x.rs`, and by one on `m/x.txt` through the
        /// watch at `m`, which it passes as a directory, and not by one on `x.txt`.
        #[test]
        fn a_file_holder_is_read_as_a_file_and_a_hop_as_a_directory() {
            let scan = SubtreeScan { include: globs(["*.rs"]), ..SubtreeScan::default() };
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
                ["/p/x.rs", "/p/m/x.txt"].map(watch),
                "`*.rs` refuses `x.txt`, and passes `m`"
            );
        }
    }
}
