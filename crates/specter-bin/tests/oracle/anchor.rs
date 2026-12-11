//! A watch's anchor: not there yet, unreadable, lost, replaced or made again.

use super::{DEFAULT, per_file, replacing};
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
            end: pending; view unset; reference unset
            ",
        );
}

/// A watch named at a file the daemon may not read, named twice: `q` joins `p`'s Profile in the
/// millisecond `p`'s descent reaches the file, after the step whose watch the sensor refused.
#[test]
fn a_second_watch_named_at_an_unreadable_file_in_its_refusals_millisecond() {
    Scenario::new()
        .with(Op::write("p", 1))
        .with(Op::chmod("p", 0o200))
        .watch(Watch::at("p"))
        .watch(Watch::at("p").named("q").attached(2))
        .until(3000)
        .run()
        .pins(
            "
            2 p parked
            2 p pending
            2 q pending
            4 p parked
            4 q parked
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
            4 idle
            2004 #1 held {a.txt=1 b=1} per-file[b]
            2306 idle
            4000 pending
            5504 idle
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
            4 idle
            2004 #1 held {a.txt=1 b=1} per-file[b]
            2306 idle
            4000 pending
            5006 #2 held {n=1} per-file[n]
            5308 idle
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
            4 w idle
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
        6 idle
        1504 #1 held {first=0} diff c:[first]
        1804 idle
        4500 pending
        5004 #2 held {} diff d:[first]
        5304 idle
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
        4 outer idle
        6 inner idle
        1504 inner #1 held {first=0} diff c:[first]
        1804 inner idle
        1807 outer #1 held {build/{first=0}} diff c:[build/first]
        2107 outer idle
        4500 inner pending
        5004 inner #2 held {} diff d:[first]
        5304 inner idle
        5307 outer #2 held {build/{}} diff c:[build] d:[build,build/first]
        5607 outer idle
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
        8 idle
        1504 #1 held {first=0} diff c:[first]
        1804 idle
        3500 pending
        8004 #2 held {} diff d:[first]
        8304 idle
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
        8 idle
        1504 #1 held {first=0} diff c:[first]
        1804 idle
        3500 pending
        6006 #2 held {} diff d:[first]
        6306 idle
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
        8 idle
        1504 #1 held {first=0} diff c:[first]
        1804 idle
        3500 pending
        6006 #2 held {} diff d:[first]
        6306 idle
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
        8 idle
        1504 #1 held {first=0} diff c:[first]
        1804 idle
        3500 pending
        6006 #2 held {} diff d:[first]
        6306 idle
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
        8 idle
        1504 #1 held {first=0} diff c:[first]
        1804 idle
        3500 pending
        8004 #2 held {} diff d:[first]
        8304 idle
        10504 #3 held {second=0} diff c:[second]
        10804 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// An inner watch at `w/build`; an outer watch at `w` attaches at 1000. After the drain of the
/// instant its cold Seed's answer is stepped in, `build` is replaced; a file is made in the new
/// `build` at 4000.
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
            6 inner idle
            1002 inner pending
            2006 inner #1 held {} diff d:[f]
            2306 inner idle
            2309 outer #1 held {build/{}} diff c:[build] d:[build,build/f]
            2609 outer idle
            5004 inner #2 held {g=1} diff c:[g]
            5304 inner idle
            5307 outer #2 held {build/{g=1}} diff c:[build/g]
            5607 outer idle
            end inner: idle; view = disk; reference = disk
            end outer: idle; view = disk; reference = disk
            ",
        );
}
