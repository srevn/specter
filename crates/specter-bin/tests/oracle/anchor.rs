//! A watch's anchor: a file, not there yet, unreadable, lost, replaced or made again.

use super::{DEFAULT, STRUCTURE, per_file, replacing};
use specter_bin::testkit::world::{At, Command, Op, Scenario, Watch};

/// A watch waiting for `w/x/y`; `x` is made as a file at 1000.
#[test]
fn a_pending_path_whose_directory_is_made_as_a_file() {
    Scenario::new()
        .with(Op::mkdir("w"))
        .watch(Watch::at("w/x/y"))
        .at(1000, Op::write("w/x", 1))
        .until(3000)
        .run()
        .pins(
            "
            0 pending
            end: pending; view unset; reference unset
            ",
        );
}

/// A watch named at a file the daemon may not read, named twice: `p` is refused its watch at the
/// start and rests on that, and `q`, attached at 2, is refused the same watch and rests beside it,
/// `p` told nothing.
#[test]
fn a_second_watch_named_at_an_unreadable_file_rests_beside_the_first() {
    Scenario::new()
        .with(Op::write("p", 1))
        .with(Op::chmod("p", 0o200))
        .watch(Watch::at("p"))
        .watch(Watch::at("p").named("q").attached(2))
        .until(3000)
        .run()
        .pins(
            "
            0 p parked
            2 q parked
            end p: parked; view unset; reference unset
            end q: parked; view unset; reference unset
            ",
        );
}

#[test]
fn a_per_file_watchs_anchor_lost_and_restored() {
    per_file()
        .at(1000, Op::write("w/b", 1))
        .at(4000, Op::remove_all("w"))
        .at(4500, Op::mkdir("w"))
        .at(7000, Op::write("w/c1", 1))
        .at(10_000, Op::write("w/c2", 1))
        .run()
        .pins(
            "
            2 idle
            2004 #1 held {a.txt=1 b=1} per-file[b]
            2306 idle
            4000 pending
            5502 idle
            8004 #2 held {c1=1} per-file[c1]
            8306 idle
            11004 #3 held {c1=1 c2=1} per-file[c2]
            11306 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// The same watch's anchor replaced at 4000 by a directory holding `n`: what the anchor returns with
/// is measured against the tree its last run left, so `n` runs.
#[test]
fn a_per_file_watchs_anchor_replaced_by_one_holding_a_file() {
    replacing("w", &["n"])
        .into_iter()
        .fold(per_file().at(1000, Op::write("w/b", 1)), |s, op| s.at(4000, op))
        .run()
        .pins(
            "
            2 idle
            2004 #1 held {a.txt=1 b=1} per-file[b]
            2306 idle
            5004 #2 held {n=1} per-file[n]
            5306 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// A per-file watch on the file `f`, of one byte, appended at 1000 and at 5000.
#[test]
fn a_file_anchor_appended_under_a_per_file_watch() {
    Scenario::new()
        .with(Op::write("f", 1))
        .watch(Watch::at("f").per_file())
        .at(1000, Op::append("f", 1))
        .at(5000, Op::append("f", 1))
        .run()
        .pins(
            "
            2 idle
            2002 #1 held file=2 per-file[.]
            2302 idle
            6002 #2 held file=3 per-file[.]
            6302 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// A per-file watch on the file `f`, saved every 500 ms from 1000 to 5500, each save written beside
/// it and renamed over it. A save is a change like another, so the run is forced at the deadline
/// the first one set, and the last, made while that run's command is out, runs once it settles. A
/// subtree run's diff would turn on the inode numbers the file system hands back.
#[test]
fn a_file_anchor_saved_by_rename_past_max_settle() {
    Scenario::new()
        .with(Op::write("f", 1))
        .watch(Watch::at("f").per_file().max_settle(4000))
        .each(1000, 500, (2..=11).map(|bytes| Op::write("f.tmp", bytes)))
        .every(1000, 5500, 500, &Op::rename("f.tmp", "f"))
        .command(1, Command::lasting(1000))
        .run()
        .pins(
            "
            2 idle
            5002 #1 forced held file=10 per-file[.]
            7006 #2 held file=11 per-file[.]
            7306 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// An outer watch at `w`, and an inner one waiting at `w/in`: `in` made at 1000 and `in/a` at 1100;
/// the inner watch's first command lasts two seconds and writes `in/out` 100 ms in.
#[test]
fn an_inner_watchs_anchor_appearing_under_an_outer() {
    Scenario::new()
        .with(Op::mkdir("w"))
        .watch(Watch::at("w").events(DEFAULT))
        .watch(Watch::at("w/in").named("in").events(DEFAULT))
        .at(1000, Op::mkdir("w/in"))
        .at(1100, Op::write("w/in/a", 1))
        .command_of("in", 1, Command::lasting(2000))
        .at(At::fire_of("in", 1, 100), Op::write("w/in/out", 1))
        .run()
        .pins(
            "
            0 in pending
            2 w idle
            2104 in #1 held {a=1} diff c:[a]
            4106 in idle
            4108 w #1 held {in/{a=1 out=1}} diff c:[in,in/a,in/out]
            4408 w idle
            end w: idle; view = disk; reference = disk
            end in: idle; view = disk; reference = disk
            ",
        );
}

/// `w/build` watched, replaced at 4500, and a file made in it at 9000; under an outer watch at `w`
/// or alone.
fn rebuilt(watches: impl IntoIterator<Item = Watch>) -> Scenario {
    let built = watches
        .into_iter()
        .fold(Scenario::new().with(Op::mkdir("w")).with(Op::mkdir("w/build")), Scenario::watch)
        .at(1000, Op::write("w/build/first", 0));
    replacing("w/build", &[])
        .into_iter()
        .fold(built, |s, op| s.at(4500, op))
        .at(9000, Op::write("w/build/second", 0))
        .until(13_000)
}

/// `a_watched_directory_rebuilt_under_an_outer_watch`'s control: the rebuilt directory under its
/// own watch alone.
#[test]
fn a_watched_directory_rebuilt() {
    rebuilt([Watch::at("w/build").named("inner").settle(500)]).run().pins(
        "
        2 idle
        1504 #1 held {first=0} diff c:[first]
        1804 idle
        5002 #2 held {} diff d:[first]
        5302 idle
        9504 #3 held {second=0} diff c:[second]
        9804 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn a_watched_directory_rebuilt_under_an_outer_watch() {
    rebuilt([
        Watch::at("w/build").named("inner").settle(500),
        Watch::at("w").named("outer").settle(500),
    ])
    .run()
    .pins(
        "
        2 inner idle
        2 outer idle
        1504 inner #1 held {first=0} diff c:[first]
        1804 inner idle
        1807 outer #1 held {build/{first=0}} diff c:[build/first]
        2107 outer idle
        5002 inner #2 held {} diff d:[first]
        5302 inner idle
        5305 outer #2 held {build/{}} diff c:[build] d:[build,build/first]
        5605 outer idle
        9504 inner #3 held {second=0} diff c:[second]
        9804 inner idle
        9807 outer #3 held {build/{second=0}} diff c:[build/second]
        10107 outer idle
        end inner: idle; view = disk; reference = disk
        end outer: idle; view = disk; reference = disk
        ",
    );
}

/// A watch at `x/build/out`, with `siblings` beside it in `build`. The path is removed at 3500 by
/// `removal`, and made again: `build` at 5500, `out` at `out`.
fn made_again(siblings: &[&str], removal: &[Op], out: u64) -> Scenario {
    let tree = siblings.iter().fold(
        Scenario::new()
            .with(Op::mkdir("x"))
            .with(Op::mkdir("x/build"))
            .with(Op::mkdir("x/build/out")),
        |tree, name| tree.with(Op::write(format!("x/build/{name}"), 0)),
    );
    removal
        .iter()
        .fold(tree.watch(Watch::at("x/build/out").settle(500)), |s, op| s.at(3500, op.clone()))
        .at(1000, Op::write("x/build/out/first", 0))
        .at(5500, Op::mkdir("x/build"))
        .at(out, Op::mkdir("x/build/out"))
        .at(out + 2500, Op::write("x/build/out/second", 0))
        .until(out + 6000)
}

/// The anchor's siblings go first, then the anchor, then its parent.
fn sibling_first() -> [Op; 5] {
    [
        Op::remove("x/build/aaa"),
        Op::remove("x/build/out/first"),
        Op::remove_all("x/build/out"),
        Op::remove("x/build/zzz"),
        Op::remove_all("x/build"),
    ]
}

/// The anchor alone in its parent, the parent made again two seconds before the anchor.
#[test]
fn a_watched_path_made_again_under_its_parent_claim() {
    made_again(&[], &[Op::remove_all("x/build")], 7500).run().pins(
        "
        2 idle
        1504 #1 held {first=0} diff c:[first]
        1804 idle
        3500 pending
        8002 #2 held {} diff d:[first]
        8302 idle
        10504 #3 held {second=0} diff c:[second]
        10804 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// The path made again in one `mkdir -p`.
#[test]
fn a_watched_path_made_again_at_once_its_siblings_removed_first() {
    made_again(&["aaa", "zzz"], &sibling_first(), 5500).run().pins(
        "
        2 idle
        1504 #1 held {first=0} diff c:[first]
        1804 idle
        3500 pending
        6002 #2 held {} diff d:[first]
        6302 idle
        8504 #3 held {second=0} diff c:[second]
        8804 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn a_watched_path_made_again_at_once_its_anchor_removed_first() {
    made_again(
        &["aaa", "zzz"],
        &[
            Op::remove("x/build/out/first"),
            Op::remove_all("x/build/out"),
            Op::remove("x/build/aaa"),
            Op::remove("x/build/zzz"),
            Op::remove_all("x/build"),
        ],
        5500,
    )
    .run()
    .pins(
        "
        2 idle
        1504 #1 held {first=0} diff c:[first]
        1804 idle
        3500 pending
        6002 #2 held {} diff d:[first]
        6302 idle
        8504 #3 held {second=0} diff c:[second]
        8804 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn a_watched_path_made_again_at_once_by_rm_rf() {
    made_again(&["aaa", "zzz"], &[Op::remove_all("x/build")], 5500).run().pins(
        "
        2 idle
        1504 #1 held {first=0} diff c:[first]
        1804 idle
        3500 pending
        6002 #2 held {} diff d:[first]
        6302 idle
        8504 #3 held {second=0} diff c:[second]
        8804 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// The path made again in two steps, two seconds apart.
#[test]
fn a_watched_path_made_again_in_two_steps() {
    made_again(&["aaa", "zzz"], &sibling_first(), 7500).run().pins(
        "
        2 idle
        1504 #1 held {first=0} diff c:[first]
        1804 idle
        3500 pending
        8002 #2 held {} diff d:[first]
        8302 idle
        10504 #3 held {second=0} diff c:[second]
        10804 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// An inner watch at `w/build`; an outer watch at `w` attaches at 1000. After the drain of the
/// instant its cold Seed's answer is stepped in, `build` is replaced; a file is made in the new
/// `build` at 4000. The outer's asks have the inner hold the new one at once, and the going of the
/// last one's `f`, told a millisecond later, is the outer's alone to hear: it restarts no quiet of
/// the inner's.
#[test]
fn an_inner_anchor_replaced_before_the_outer_commits_it() {
    let inner_and_outer = Scenario::new()
        .with(Op::mkdir("w"))
        .with(Op::mkdir("w/build"))
        .with(Op::write("w/build/f", 1))
        .watch(Watch::at("w/build").named("inner"))
        .watch(Watch::at("w").named("outer").attached(1000));
    replacing("w/build", &[])
        .into_iter()
        .fold(inner_and_outer, |s, op| s.after_drain(At::read_by("outer", "w/build", 1), op))
        .at(4000, Op::write("w/build/g", 1))
        .until(8000)
        .run()
        .pins(
            "
            2 inner idle
            2004 inner #1 held {} diff d:[f]
            2304 inner idle
            2307 outer #1 held {build/{}} diff c:[build] d:[build,build/f]
            2607 outer idle
            5004 inner #2 held {g=1} diff c:[g]
            5304 inner idle
            5307 outer #2 held {build/{g=1}} diff c:[build/g]
            5607 outer idle
            end inner: idle; view = disk; reference = disk
            end outer: idle; view = disk; reference = disk
            ",
        );
}

/// A watch waiting at `a/b/c` for `x`. `a/b` is renamed away at 1000, which no watch hears, and the
/// file made in the moved `c` at 2000 is the one news that sends the watch looking. The path is made
/// again from 3000.
fn pending_path_renamed_away() -> Scenario {
    Scenario::new()
        .with(Op::mkdir("a"))
        .with(Op::mkdir("a/b"))
        .with(Op::mkdir("a/b/c"))
        .watch(Watch::at("a/b/c/x"))
        .at(1000, Op::rename("a/b", "a/gone"))
        .at(2000, Op::write("a/gone/c/other", 1))
        .at(3000, Op::mkdir("a/b"))
        .at(3000, Op::mkdir("a/b/c"))
        .at(4000, Op::mkdir("a/b/c/x"))
        .until(8000)
}

/// `a_directory_on_a_pending_path_replaced_by_a_file`'s control: nothing takes the name.
#[test]
fn a_directory_on_a_pending_path_renamed_away() {
    pending_path_renamed_away().run().pins(
        "
        0 pending
        5002 #1 held {} diff ∅
        5302 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// A file takes `a/b`'s name at 1000, and goes at 2500.
#[test]
fn a_directory_on_a_pending_path_replaced_by_a_file() {
    pending_path_renamed_away()
        .at(1000, Op::write("a/b", 1))
        .at(2500, Op::remove("a/b"))
        .run()
        .pins(
            "
            0 pending
            5002 #1 held {} diff ∅
            5302 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// A watch on `d/e/a`. `d` is renamed away at 1000, which no watch hears, and the file made in the
/// moved anchor at 2000 sends a read to the anchor's path. The path is made again at 4000, and a
/// file in it at 6000.
fn watched_path_renamed_away() -> Scenario {
    Scenario::new()
        .with(Op::mkdir("d"))
        .with(Op::mkdir("d/e"))
        .with(Op::mkdir("d/e/a"))
        .watch(Watch::at("d/e/a"))
        .at(1000, Op::rename("d", "gone"))
        .at(2000, Op::write("gone/e/a/f", 1))
        .at(4000, Op::mkdir("d"))
        .at(4000, Op::mkdir("d/e"))
        .at(4000, Op::mkdir("d/e/a"))
        .at(6000, Op::write("d/e/a/g", 1))
        .until(10_000)
}

/// `a_directory_on_a_watched_path_replaced_by_a_file`'s control: nothing takes the name.
#[test]
fn a_directory_on_a_watched_path_renamed_away() {
    watched_path_renamed_away().run().pins(
        "
        2 idle
        2002 pending
        5002 #1 held {} diff ∅
        5302 idle
        7004 #2 held {g=1} diff c:[g]
        7304 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// A file takes `d`'s name at 1000, and goes at 3000.
#[test]
fn a_directory_on_a_watched_path_replaced_by_a_file() {
    watched_path_renamed_away().at(1000, Op::write("d", 1)).at(3000, Op::remove("d")).run().pins(
        "
        2 idle
        2002 pending
        5002 #1 held {} diff ∅
        5302 idle
        7004 #2 held {g=1} diff c:[g]
        7304 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// A watch on `d/e/a`, which holds `f` and `s/g`. At 1000 `d` is renamed away and the path made
/// again, holding `s/h`; no watch hears it, and the file made at 3000 in the `s` that left sends a
/// read there. A file is made in the new `a` at 6000. At 9000 `d/e`, which the watch stands on, is
/// renamed away, and the path made again holding `j`.
#[test]
fn a_watched_path_swapped_two_names_up_is_heard_from_the_next_read() {
    let path = ["d", "d/e", "d/e/a"].map(Op::mkdir);
    let tree = path.iter().cloned().fold(Scenario::new(), Scenario::with);
    let left = tree
        .with(Op::write("d/e/a/f", 1))
        .with(Op::mkdir("d/e/a/s"))
        .with(Op::write("d/e/a/s/g", 1))
        .watch(Watch::at("d/e/a"))
        .at(1000, Op::rename("d", "gone"));
    path.iter()
        .cloned()
        .fold(left, |scenario, op| scenario.at(1000, op))
        .at(1000, Op::mkdir("d/e/a/s"))
        .at(1000, Op::write("d/e/a/s/h", 1))
        .at(3000, Op::write("gone/e/a/s/stray", 1))
        .at(6000, Op::write("d/e/a/i", 1))
        .at(9000, Op::rename("d/e", "d/left"))
        .at(9000, Op::mkdir("d/e"))
        .at(9000, Op::mkdir("d/e/a"))
        .at(9000, Op::write("d/e/a/j", 1))
        .until(13_000)
        .run()
        .pins(
            "
            2 idle
            4046 #1 held {s/{h=1}} diff c:[s,s/h] d:[f,s,s/g]
            4346 idle
            7004 #2 held {i=1 s/{h=1}} diff c:[i]
            7304 idle
            10004 #3 held {j=1} diff c:[j] d:[i,s,s/h]
            10304 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// A watch on `d/e/a`. At 1000 `d` is renamed away and `d/e` made again without `a`; no watch hears
/// it, and the file made at 2000 in the `a` that left sends a read to the path. `a` is made at 4000,
/// and a file in it at 6000.
#[test]
fn a_watched_path_swapped_two_names_up_for_one_that_lacks_its_end() {
    Scenario::new()
        .with(Op::mkdir("d"))
        .with(Op::mkdir("d/e"))
        .with(Op::mkdir("d/e/a"))
        .watch(Watch::at("d/e/a"))
        .at(1000, Op::rename("d", "gone"))
        .at(1000, Op::mkdir("d"))
        .at(1000, Op::mkdir("d/e"))
        .at(2000, Op::write("gone/e/a/f", 1))
        .at(4000, Op::mkdir("d/e/a"))
        .at(6000, Op::write("d/e/a/g", 1))
        .until(10_000)
        .run()
        .pins(
            "
            2 idle
            2002 pending
            5002 #1 held {} diff ∅
            5302 idle
            7004 #2 held {g=1} diff c:[g]
            7304 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// A watch on `d/e/a`, which holds `f`. `d` is renamed away at 1000 and again at 5000, and the path
/// made again holding `g`, then `h`: no watch hears it, and an operator has the watch look at 2000
/// and at 6000. At 10000 `d/e`, which the watch stands on, is renamed away, and the path made again
/// holding `i`.
#[test]
fn a_watched_path_swapped_two_names_up_is_found_at_each_look() {
    let path = ["d", "d/e", "d/e/a"];
    let swap = |scenario: Scenario, at: u64, from: &str, holding: &str| {
        path.into_iter()
            .filter(|dir| dir.starts_with(from))
            .map(Op::mkdir)
            .chain([Op::write(format!("d/e/a/{holding}"), 1)])
            .fold(scenario.at(at, Op::rename(from, format!("d{at}"))), |s, op| s.at(at, op))
    };
    let mut scenario = path
        .into_iter()
        .map(Op::mkdir)
        .chain([Op::write("d/e/a/f", 1)])
        .fold(Scenario::new(), Scenario::with)
        .watch(Watch::at("d/e/a"));
    scenario = swap(scenario, 1000, "d", "g").look_again(2000);
    scenario = swap(scenario, 5000, "d", "h").look_again(6000);
    scenario = swap(scenario, 10_000, "d/e", "i");
    scenario.run().pins(
        "
        2 idle
        3004 #1 held {g=1} diff c:[g] d:[f]
        3304 idle
        7004 #2 held {h=1} diff c:[h] d:[g]
        7304 idle
        11004 #3 held {i=1} diff c:[i] d:[h]
        11304 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// `w` on the directory `w`, and `file` on `x/f`. At 1000 the daemon may read none of `w`, `x/f`
/// and `x`, which it may search still, and at 2000 an operator has each watch look: the kernel keeps
/// what stands. `x/f` is written at 3000, a file made in `w`, open again, at 5000, and `x` renamed
/// away at 9000.
#[test]
fn a_watched_path_closed_as_a_look_comes_is_heard_on() {
    Scenario::new()
        .with(Op::mkdir("w"))
        .with(Op::mkdir("x"))
        .with(Op::write("x/f", 1))
        .watch(Watch::at("w"))
        .watch(Watch::at("x/f").named("file"))
        .at(1000, Op::chmod("w", 0o000))
        .at(1000, Op::chmod("x/f", 0o200))
        .at(1000, Op::chmod("x", 0o311))
        .look_again(2000)
        .at(3000, Op::append("x/f", 1))
        .at(5000, Op::chmod("w", 0o755))
        .at(5000, Op::write("w/g", 1))
        .at(9000, Op::chmod("x", 0o755))
        .at(9000, Op::rename("x", "y"))
        .run()
        .pins(
            "
            2 file idle
            2 w idle
            4002 file #1 held file=2 diff m:[.]
            4302 file idle
            6004 w #1 held {g=1} diff c:[g]
            6304 w idle
            9000 file pending
            end w: idle; view = disk; reference = disk
            end file: pending; view unset; reference file=2
            ",
        );
}

/// A pattern over `d/e/a`, which matches `f` and `keep`. At 1000 `d` is renamed away and `d/e` made
/// again without `a`; no watch hears it, and the write at 2000 to the `f` that left sends its match
/// to read a name that holds nothing. The pattern, whose anchor that match stands on, waits for `a`
/// in the `d/e` that is there: `a` is made at 4000, holding `keep`, and `g` at 6000.
#[test]
fn a_patterns_directory_swapped_two_names_up_for_a_path_that_lacks_it() {
    ["d", "d/e", "d/e/a"]
        .map(Op::mkdir)
        .into_iter()
        .chain(["d/e/a/f", "d/e/a/keep"].map(|file| Op::write(file, 1)))
        .fold(Scenario::new(), Scenario::with)
        .watch(Watch::pattern("d/e/a/*"))
        .at(1000, Op::rename("d", "gone"))
        .at(1000, Op::mkdir("d"))
        .at(1000, Op::mkdir("d/e"))
        .at(2000, Op::append("gone/e/a/f", 1))
        .at(4000, Op::mkdir("d/e/a"))
        .at(4000, Op::write("d/e/a/keep", 2))
        .at(6000, Op::write("d/e/a/g", 1))
        .until(12_000)
        .run()
        .pins(
            "
            2 d/e/a/* idle
            4 d/e/a/*@d/e/a/f idle
            4 d/e/a/*@d/e/a/keep idle
            3002 d/e/a/* pending
            3002 d/e/a/*@d/e/a/f pending
            3002 d/e/a/*@d/e/a/keep pending
            4154 d/e/a/* idle
            4154 d/e/a/*@d/e/a/f gone
            5004 d/e/a/*@d/e/a/keep #1 held file=2 diff c:[.] d:[.]
            5304 d/e/a/*@d/e/a/keep idle
            6154 d/e/a/* idle
            7158 d/e/a/*@d/e/a/g #1 held file=1 diff c:[.]
            7458 d/e/a/*@d/e/a/g idle
            end d/e/a/*: idle; view = disk; reference = disk
            end d/e/a/*@d/e/a/keep: idle; view = disk; reference = disk
            end d/e/a/*@d/e/a/g: idle; view = disk; reference = disk
            ",
        );
}

/// A watch on `d/e/a`. Its parent `d/e` is renamed away at 1000, and a file is made in the moved
/// anchor at 2000. The path is made again at 4000, and a file in it at 6000.
#[test]
fn a_watched_paths_parent_renamed_away() {
    Scenario::new()
        .with(Op::mkdir("d"))
        .with(Op::mkdir("d/e"))
        .with(Op::mkdir("d/e/a"))
        .watch(Watch::at("d/e/a"))
        .at(1000, Op::rename("d/e", "d/gone"))
        .at(2000, Op::write("d/gone/a/f", 1))
        .at(4000, Op::mkdir("d/e"))
        .at(4000, Op::mkdir("d/e/a"))
        .at(6000, Op::write("d/e/a/g", 1))
        .until(10_000)
        .run()
        .pins(
            "
            2 idle
            1000 pending
            5002 #1 held {} diff ∅
            5302 idle
            7004 #2 held {g=1} diff c:[g]
            7304 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// `one` on `d/p/a`. After the drain at 1000 `d/p` is renamed away and made again holding `b`, and
/// `two` attaches on `d/p/b` in that instant: it stands on the new `d/p` by `one`'s watch of the
/// old one, whose departure is stepped an instant later. A file is made in `b` at 3000.
#[test]
fn a_parent_swapped_as_a_second_watch_attaches_under_it() {
    Scenario::new()
        .with(Op::mkdir("d"))
        .with(Op::mkdir("d/p"))
        .with(Op::mkdir("d/p/a"))
        .watch(Watch::at("d/p/a").named("one"))
        .watch(Watch::at("d/p/b").named("two").attached(1000))
        .after_drain(1000, Op::rename("d/p", "d/q"))
        .after_drain(1000, Op::mkdir("d/p"))
        .after_drain(1000, Op::mkdir("d/p/b"))
        .at(3000, Op::write("d/p/b/f", 1))
        .until(6000)
        .run()
        .pins(
            "
            2 one idle
            1001 one pending
            1002 two idle
            4004 two #1 held {f=1} diff c:[f]
            4304 two idle
            end one: pending; view unset; reference {}
            end two: idle; view = disk; reference = disk
            ",
        );
}

/// A watch on `d/p/src`. `d/p` is moved to `d/q` at 1000 and a link to it left at its name, as `mv
/// d/p d/q && ln -s q d/p`; a file is made in the moved `src` at 2000, and another at 4000.
#[test]
fn a_watched_paths_parent_moved_and_a_link_left_at_its_name() {
    Scenario::new()
        .with(Op::mkdir("d"))
        .with(Op::mkdir("d/p"))
        .with(Op::mkdir("d/p/src"))
        .watch(Watch::at("d/p/src"))
        .at(1000, Op::rename("d/p", "d/q"))
        .at(1000, Op::symlink("q", "d/p"))
        .at(2000, Op::write("d/q/src/f", 1))
        .at(4000, Op::write("d/q/src/g", 1))
        .until(8000)
        .run()
        .pins(
            "
            2 idle
            1000 pending
            end: pending; disk {f=1 g=1}; view unset; reference {}
            ",
        );
}

/// A watch on `d/p/src`, which holds `x`. At 1000 `d/p` is renamed away and made again holding a
/// `src` that holds `y`.
#[test]
fn a_watched_paths_parent_swapped_for_one_holding_its_name() {
    Scenario::new()
        .with(Op::mkdir("d"))
        .with(Op::mkdir("d/p"))
        .with(Op::mkdir("d/p/src"))
        .with(Op::write("d/p/src/x", 1))
        .watch(Watch::at("d/p/src"))
        .at(1000, Op::rename("d/p", "d/old"))
        .at(1000, Op::mkdir("d/p"))
        .at(1000, Op::mkdir("d/p/src"))
        .at(1000, Op::write("d/p/src/y", 1))
        .until(6000)
        .run()
        .pins(
            "
            2 idle
            2004 #1 held {y=1} diff c:[y] d:[x]
            2304 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// A watch on the file `d/p/f`, of one byte. At 2, before its first read is answered, `d/p` is
/// renamed away and made again holding an `f` of two bytes.
#[test]
fn a_file_anchors_parent_swapped_before_its_first_read_is_answered() {
    Scenario::new()
        .with(Op::mkdir("d"))
        .with(Op::mkdir("d/p"))
        .with(Op::write("d/p/f", 1))
        .watch(Watch::at("d/p/f"))
        .at(2, Op::rename("d/p", "d/old"))
        .at(2, Op::mkdir("d/p"))
        .at(2, Op::write("d/p/f", 2))
        .until(6000)
        .run()
        .pins(
            "
            1006 #1 held file=2 diff c:[.]
            1306 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// A watch on `g/p/w`, `g/p` of mode `0311` from before it attaches: the daemon may search it and
/// not watch it, so the watch stands on `g`. `g/other` is made at 500, `g/p` renamed away at 1000,
/// and the path made again at 2000.
#[test]
fn an_unwatchable_parent_of_a_watched_path_renamed_away() {
    Scenario::new()
        .with(Op::mkdir("g"))
        .with(Op::mkdir("g/p"))
        .with(Op::mkdir("g/p/w"))
        .with(Op::chmod("g/p", 0o311))
        .watch(Watch::at("g/p/w"))
        .at(500, Op::mkdir("g/other"))
        .at(1000, Op::rename("g/p", "g/q"))
        .at(2000, Op::mkdir("g/p"))
        .at(2000, Op::mkdir("g/p/w"))
        .until(6000)
        .run()
        .pins(
            "
            2 idle
            1000 pending
            3002 #1 held {} diff ∅
            3302 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// `inner` on `d/p/a`. After the drain at 1000 `d/p` is renamed away and made again, and `outer`
/// attaches at `d/p` in that instant: its ask binds the new `d/p`, and the kernel drops the old one's
/// departure with the watch it was queued on. A file is made in the moved `a` at 3000.
#[test]
fn a_parent_swapped_as_a_watch_attaches_at_it() {
    Scenario::new()
        .with(Op::mkdir("d"))
        .with(Op::mkdir("d/p"))
        .with(Op::mkdir("d/p/a"))
        .watch(Watch::at("d/p/a").named("inner"))
        .watch(Watch::at("d/p").named("outer").attached(1000))
        .after_drain(1000, Op::rename("d/p", "d/q"))
        .after_drain(1000, Op::mkdir("d/p"))
        .at(3000, Op::write("d/q/a/f", 1))
        .until(6000)
        .run()
        .pins(
            "
            2 inner idle
            1000 inner pending
            1002 outer idle
            end inner: pending; view unset; reference {}
            end outer: idle; view = disk; reference = disk
            ",
        );
}

/// `q` on `d`, at rest over `d/f`. After the drain at 1000 `d/f` is saved by rename, and `p` attaches
/// at `d/f` in that instant, under `q`'s mask: its claim asks for `d/f`'s watch, which binds the
/// saved file, and the kernel drops the old one's departure with the watch it was queued on.
#[test]
fn a_file_saved_by_rename_as_a_watch_attaches_at_it() {
    Scenario::new()
        .with(Op::mkdir("d"))
        .with(Op::write("d/f", 1))
        .watch(Watch::at("d").named("q"))
        .watch(Watch::at("d/f").named("p").attached(1000))
        .after_drain(1000, Op::write("d/f.new", 2))
        .after_drain(1000, Op::rename("d/f.new", "d/f"))
        .until(8000)
        .run()
        .pins(
            "
            2 q idle
            1002 p idle
            2005 q #1 held {f=2} diff c:[f] d:[f]
            2305 q idle
            end q: idle; view = disk; reference = disk
            end p: idle; view = disk; reference = disk
            ",
        );
}

/// A watch on `x/build/out`, its first run's command lasting 2 s. 100 ms into the run `x/build` is
/// renamed away, it is made again `made` ms into the run, and by 500 ms the path is whole again with
/// a file in it, as a deploy's `mv current old; mv new current` leaves it. After the run a file is
/// made in the new `out` at 8000, `x/build` is renamed away at 10000, and a file is made in what
/// moved at 12000.
fn parent_rebuilt_during_its_run(made: u64) -> Scenario {
    Scenario::new()
        .with(Op::mkdir("x"))
        .with(Op::mkdir("x/build"))
        .with(Op::mkdir("x/build/out"))
        .watch(Watch::at("x/build/out"))
        .at(1000, Op::write("x/build/out/f", 1))
        .command(1, Command::lasting(2000))
        .at(At::fire(1, 100), Op::rename("x/build", "x/old"))
        .at(At::fire(1, made), Op::mkdir("x/build"))
        .at(At::fire(1, 500), Op::mkdir("x/build/out"))
        .at(At::fire(1, 500), Op::write("x/build/out/f", 1))
        .at(8000, Op::write("x/build/out/g", 1))
        .at(10_000, Op::rename("x/build", "x/gone"))
        .at(12_000, Op::write("x/gone/out/h", 1))
        .until(15_000)
}

/// `x/build` made again with the rest of the path, 500 ms into the run.
#[test]
fn a_watched_paths_parent_moved_and_made_again_during_its_run() {
    parent_rebuilt_during_its_run(500).run().pins(
        "
        2 idle
        2004 #1 held {f=1} diff c:[f]
        4006 idle
        9004 #2 held {f=1 g=1} diff c:[g]
        9304 idle
        10000 pending
        end: pending; view unset; reference {f=1 g=1}
        ",
    );
}

/// `x/build` made again at once, and `out` in it 400 ms later.
#[test]
fn a_watched_paths_parent_swapped_during_its_run_for_one_without_it() {
    parent_rebuilt_during_its_run(100).run().pins(
        "
        2 idle
        2004 #1 held {f=1} diff c:[f]
        4006 idle
        9004 #2 held {f=1 g=1} diff c:[g]
        9304 idle
        10000 pending
        end: pending; view unset; reference {f=1 g=1}
        ",
    );
}

/// `outer` on `x/build/out`, its mask its listing alone, and `inner` on `x/build/out/logs`, which
/// stands on `outer`'s anchor. `x/build` is renamed away at 1000, which raises nothing on `out` or
/// `logs`; a file is made in the moved `logs` at 2000; the path is made again at 4000, and a file
/// in the new `logs` at 6000.
#[test]
fn a_watched_paths_parent_renamed_away_above_a_watch_inside_it() {
    Scenario::new()
        .with(Op::mkdir("x"))
        .with(Op::mkdir("x/build"))
        .with(Op::mkdir("x/build/out"))
        .with(Op::mkdir("x/build/out/logs"))
        .watch(Watch::at("x/build/out").named("outer").events(STRUCTURE))
        .watch(Watch::at("x/build/out/logs").named("inner"))
        .at(1000, Op::rename("x/build", "x/old"))
        .at(2000, Op::write("x/old/out/logs/f", 1))
        .at(4000, Op::mkdir("x/build"))
        .at(4000, Op::mkdir("x/build/out"))
        .at(4000, Op::mkdir("x/build/out/logs"))
        .at(6000, Op::write("x/build/out/logs/g", 1))
        .until(10_000)
        .run()
        .pins(
            "
            2 inner idle
            2 outer idle
            1000 outer pending
            1000 inner pending
            5002 inner #1 held {} diff ∅
            5302 inner idle
            5305 outer #1 held {logs/{}} diff c:[logs] d:[logs]
            5607 outer idle
            7004 inner #2 held {g=1} diff c:[g]
            7304 inner idle
            7307 outer #2 held {logs/{g=1}} diff c:[logs/g]
            7609 outer idle
            end outer: idle; view = disk; reference = disk
            end inner: idle; view = disk; reference = disk
            ",
        );
}

/// A watch on `d/w`, `d` of mode `0311` from before it attaches: the daemon may search `d` and not
/// read it. The mode is put back at 2000, and a file made in `w` at 3000.
#[test]
fn a_path_through_a_directory_searched_and_not_read() {
    Scenario::new()
        .with(Op::mkdir("d"))
        .with(Op::mkdir("d/w"))
        .with(Op::chmod("d", 0o311))
        .watch(Watch::at("d/w"))
        .at(2000, Op::chmod("d", 0o755))
        .at(3000, Op::write("d/w/f", 1))
        .until(6000)
        .run()
        .pins(
            "
            2 idle
            4004 #1 held {f=1} diff c:[f]
            4304 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// `deep` on `a/b/c`, three names under the root, and `late` on `l/m`, attached at 1000.
#[test]
fn a_watch_three_names_under_the_root_and_one_attached_late() {
    Scenario::new()
        .with(Op::mkdir("a"))
        .with(Op::mkdir("a/b"))
        .with(Op::mkdir("a/b/c"))
        .with(Op::mkdir("l"))
        .with(Op::mkdir("l/m"))
        .watch(Watch::at("a/b/c").named("deep"))
        .watch(Watch::at("l/m").named("late").attached(1000))
        .until(3000)
        .run()
        .pins(
            "
            2 deep idle
            1002 late idle
            end deep: idle; view = disk; reference = disk
            end late: idle; view = disk; reference = disk
            ",
        );
}
