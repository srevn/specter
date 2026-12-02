//! H: the cases met beyond the matrix.

use super::{DEFAULT, STRUCTURE, on, primed, replacing, w};
use specter_bin::testkit::world::{At, Command, Op, Scenario, Watch};

/// A per-file Sub alone, structure-only, over `a.txt`.
fn per_file() -> Scenario {
    on(Watch::at("w").per_file().events(STRUCTURE)).with(Op::write("w/a.txt", 1))
}

/// `b.txt` made at 3, as the cold Seed's walk reads: the walk is kept and its answer, `b.txt` in
/// it, is the baseline; the event opened the window, and the read a `settle` after it concludes on
/// the baseline. The files made after the first read run.
#[test]
fn h01_an_event_inside_a_per_file_watchs_first_read() {
    per_file()
        .at(3, Op::write("w/b.txt", 1))
        .at(3000, Op::write("w/c1", 1))
        .at(6000, Op::write("w/c2", 1))
        .until(10_000)
        .run()
        .pins(
            "
            1005 idle
            4004 #1 held {a.txt=1 b.txt=1 c1=1} per-file[c1]
            4306 idle
            7004 #2 held {a.txt=1 b.txt=1 c1=1 c2=1} per-file[c2]
            7306 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// H1's control: nothing inside the first read.
#[test]
fn h01_arrivals_after_a_per_file_watchs_first_read() {
    per_file()
        .at(3000, Op::write("w/c1", 1))
        .at(6000, Op::write("w/c2", 1))
        .until(10_000)
        .run()
        .pins(
            "
            4 idle
            4004 #1 held {a.txt=1 c1=1} per-file[c1]
            4306 idle
            7004 #2 held {a.txt=1 c1=1 c2=1} per-file[c2]
            7306 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

#[test]
fn h03_a_per_file_watchs_anchor_lost_and_restored() {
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
fn h03_a_per_file_watchs_anchor_replaced_by_one_holding_a_file() {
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

/// A per-file glob whose match appears after the first pass; files arrive in it.
fn a_match_appearing(watch: Watch) -> Scenario {
    Scenario::new()
        .with(Op::mkdir("w"))
        .watch(watch)
        .at(1000, Op::mkdir("w/m"))
        .at(3000, Op::write("w/m/a", 1))
        .at(6000, Op::write("w/m/b", 1))
        .until(10_000)
}

#[test]
fn h02_a_per_file_globs_match_appearing_after_its_first_pass() {
    a_match_appearing(Watch::pattern("w/*").per_file()).run().pins(
        "
        4 w/* idle
        1154 w/* idle
        2156 w/*@w/m idle
        4004 w/*@w/m #1 held {a=1} per-file[a]
        4306 w/*@w/m idle
        7004 w/*@w/m #2 held {a=1 b=1} per-file[b]
        7306 w/*@w/m idle
        end w/*: idle; view = disk; reference = disk
        end w/*@w/m: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn h02_a_per_file_globs_match_appearing_after_its_first_pass_structure_only() {
    a_match_appearing(Watch::pattern("w/*").per_file().events(STRUCTURE)).run().pins(
        "
        4 w/* idle
        1154 w/* idle
        2156 w/*@w/m idle
        4004 w/*@w/m #1 held {a=1} per-file[a]
        4306 w/*@w/m idle
        7004 w/*@w/m #2 held {a=1 b=1} per-file[b]
        7306 w/*@w/m idle
        end w/*: idle; view = disk; reference = disk
        end w/*@w/m: idle; view = disk; reference = disk
        ",
    );
}

/// `f.txt` truncated at 1500 and rewritten at 2300, inside the window `g.log` opened.
#[test]
fn h04_a_truncation_inside_the_window_then_a_rewrite() {
    w(DEFAULT)
        .with(Op::write("w/f.txt", 8))
        .with(Op::write("w/g.log", 1))
        .at(1000, Op::append("w/g.log", 1))
        .at(1500, Op::truncate("w/f.txt"))
        .at(2300, Op::write("w/f.txt", 16))
        .command(1, Command::lasting(100))
        .command(2, Command::lasting(100))
        .until(6000)
        .run()
        .pins(
            "
            4 idle
            3302 #1 held {f.txt=16 g.log=2} diff m:[f.txt,g.log]
            3404 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

#[test]
fn h04_a_truncation_inside_the_window_then_a_rewrite_structure_only() {
    w(STRUCTURE)
        .with(Op::write("w/f.txt", 8))
        .at(1000, Op::write("w/trig.txt", 1))
        .at(1500, Op::truncate("w/f.txt"))
        .at(2300, Op::write("w/f.txt", 16))
        .command(1, Command::lasting(100))
        .until(7000)
        .run()
        .pins(
            "
            4 idle
            4008 #1 held {f.txt=16 trig.txt=1} diff c:[trig.txt] m:[f.txt]
            4110 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// A delete, then an in-place rewrite inside the `settle`.
#[test]
fn h05_a_delete_then_a_rewrite_inside_the_settle_structure_only() {
    w(STRUCTURE)
        .with(Op::write("w/f.txt", 8))
        .with(Op::write("w/victim", 1))
        .at(1000, Op::remove("w/victim"))
        .at(1500, Op::write("w/f.txt", 16))
        .run()
        .pins(
            "
            4 idle
            3004 #1 held {f.txt=16} diff d:[victim] m:[f.txt]
            3306 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// Two watches, `w` and `w/in`: `in/x` made at 5, as the inner's cold Seed reads. The inner's first
/// read is its baseline and runs nothing; the outer runs alone.
#[test]
fn h08_an_inner_watchs_first_read_under_an_outer() {
    Scenario::new()
        .with(Op::mkdir("w"))
        .with(Op::mkdir("w/in"))
        .with(Op::write("w/in/b", 1))
        .watch(Watch::at("w").events(DEFAULT))
        .watch(Watch::at("w/in").named("in").events(DEFAULT))
        .at(5, Op::write("w/in/x", 1))
        .until(6000)
        .run()
        .pins(
            "
            4 w idle
            1007 in idle
            1009 w #1 held {in/{b=1 x=1}} diff c:[in/x]
            1311 w idle
            end w: idle; view = disk; reference = disk
            end in: idle; view = disk; reference = disk
            ",
        );
}

/// An outer watch at `w`, and an inner one waiting at `w/in`: `in` made at 1000 and `in/a` at 1100;
/// the inner watch's first command lasts two seconds and writes `in/out` 100 ms in.
#[test]
fn h08_an_inner_watchs_anchor_appearing_under_an_outer() {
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
            4410 w idle
            end w: idle; view = disk; reference = disk
            end in: idle; view = disk; reference = disk
            ",
        );
}

/// A watch waiting at `w/m`, settling in 100 ms, and a pattern `w/*` of its identity: `m` made at
/// 1000, and the watch's first command over in 10 ms, before the pattern's pass mints a Sub onto
/// its Profile; `m/a` made at 3000.
#[test]
fn h12_a_match_minted_onto_a_standing_profile() {
    Scenario::new()
        .with(Op::mkdir("w"))
        .watch(Watch::at("w/m").named("m").settle(100))
        .watch(Watch::pattern("w/*"))
        .at(1000, Op::mkdir("w/m"))
        .command(1, Command::lasting(10))
        .at(3000, Op::write("w/m/a", 1))
        .run()
        .pins(
            "
            4 w/* idle
            1104 m #1 held {} diff ∅
            1116 m idle
            1154 w/* idle
            1256 m idle
            3104 m #2 held {a=1} diff c:[a]
            3104 w/*@w/m #1 held {a=1} diff c:[a]
            3406 m idle
            end m: idle; view = disk; reference = disk
            end w/*: idle; view = disk; reference = disk
            ",
        );
}

/// A glob over `*.log`: `app.log`, matched, grows every 100 ms while files the glob does not match
/// arrive every 300 ms, each a pass of the chain.
#[test]
fn h13_a_matched_log_appended_at_every_pass() {
    super::creates(
        Scenario::new()
            .with(Op::mkdir("w"))
            .with(Op::write("w/app.log", 1))
            .watch(Watch::pattern("w/*.log"))
            .every(1000, 4000, 100, &Op::append("w/app.log", 1)),
        "n",
        1000,
        300,
        10,
    )
    .until(8000)
    .run()
    .pins(
        "
        4 w/*.log idle
        6 w/*.log@w/app.log idle
        1152 w/*.log idle
        1452 w/*.log idle
        1752 w/*.log idle
        2052 w/*.log idle
        2352 w/*.log idle
        2652 w/*.log idle
        2952 w/*.log idle
        3252 w/*.log idle
        3552 w/*.log idle
        3852 w/*.log idle
        5002 w/*.log@w/app.log #1 held file=32 diff m:[.]
        5304 w/*.log@w/app.log idle
        end w/*.log: idle; disk {app.log=32}; view {app.log=30}; reference {app.log=30}
        end w/*.log@w/app.log: idle; view = disk; reference = disk
        ",
    );
}

/// `app.log` rotated at 3500 — renamed away, and a new file made at its name — then appended five
/// times from 7000; a control append at 1000. Every watch settles in 500 ms.
fn rotated(watches: impl IntoIterator<Item = Watch>) -> Scenario {
    watches
        .into_iter()
        .fold(
            Scenario::new().with(Op::mkdir("w")).with(Op::write("w/app.log", 10)),
            Scenario::watch,
        )
        .at(1000, Op::append("w/app.log", 1))
        .at(3500, Op::rename("w/app.log", "w/app.log.1"))
        .at(3500, Op::write("w/app.log", 3))
        .each(7000, 300, (0..5).map(|_| Op::append("w/app.log", 1)))
        .until(12_000)
}

/// H10's control: the rotated name under one watch.
#[test]
fn h10_a_rotated_log_under_one_watch() {
    rotated([Watch::at("w").settle(500)]).run().pins(
        "
        4 idle
        1502 #1 held {app.log=11} diff m:[app.log]
        1804 idle
        4004 #2 held {app.log=3 app.log.1=11} diff c:[app.log] r:[app.log>app.log.1]
        4306 idle
        8702 #3 held {app.log=8 app.log.1=11} diff m:[app.log]
        9004 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn h10_a_rotated_log_under_two_watches_of_two_masks() {
    rotated([Watch::at("w").settle(500), Watch::at("w").named("per").per_file().settle(500)])
        .run()
        .pins(
            "
            4 w idle
            4 per idle
            1502 w #1 held {app.log=11} diff m:[app.log]
            1502 per #1 held {app.log=11} per-file[app.log]
            1804 w idle
            1804 per idle
            4004 w #2 held {app.log=3 app.log.1=11} diff c:[app.log] r:[app.log>app.log.1]
            4004 per #2 held {app.log=3 app.log.1=11} per-file[app.log,app.log.1]
            4306 w idle
            4606 per idle
            8702 w #3 held {app.log=8 app.log.1=11} diff m:[app.log]
            8702 per #3 held {app.log=8 app.log.1=11} per-file[app.log]
            9004 w idle
            9004 per idle
            end w: idle; view = disk; reference = disk
            end per: idle; view = disk; reference = disk
            ",
        );
}

#[test]
fn h10_a_rotated_log_under_two_watches_of_one_mask() {
    rotated([
        Watch::at("w").settle(500),
        Watch::at("w").named("w2").settle(500).max_settle(7_200_000),
    ])
    .run()
    .pins(
        "
        4 w idle
        4 w2 idle
        1502 w #1 held {app.log=11} diff m:[app.log]
        1502 w2 #1 held {app.log=11} diff m:[app.log]
        1804 w idle
        1804 w2 idle
        4004 w #2 held {app.log=3 app.log.1=11} diff c:[app.log] r:[app.log>app.log.1]
        4004 w2 #2 held {app.log=3 app.log.1=11} diff c:[app.log] r:[app.log>app.log.1]
        4306 w idle
        4306 w2 idle
        8702 w #3 held {app.log=8 app.log.1=11} diff m:[app.log]
        8702 w2 #3 held {app.log=8 app.log.1=11} diff m:[app.log]
        9004 w idle
        9004 w2 idle
        end w: idle; view = disk; reference = disk
        end w2: idle; view = disk; reference = disk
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

/// H10's control: the rebuilt directory under its own watch alone.
#[test]
fn h10_a_watched_directory_rebuilt() {
    rebuilt([Watch::at("w/build").named("inner").settle(500)]).run().pins(
        "
        6 idle
        1504 #1 held {first=0} diff c:[first]
        1806 idle
        4500 pending
        5004 #2 held {} diff d:[first]
        5306 idle
        9504 #3 held {second=0} diff c:[second]
        9806 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn h10_a_watched_directory_rebuilt_under_an_outer_watch() {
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
        1806 inner idle
        1808 outer #1 held {build/{first=0}} diff c:[build/first]
        2110 outer idle
        4500 inner pending
        5004 inner #2 held {} diff d:[first]
        5306 inner idle
        5308 outer #2 held {build/{}} diff c:[build] d:[build,build/first]
        5610 outer idle
        9504 inner #3 held {second=0} diff c:[second]
        9806 inner idle
        9808 outer #3 held {build/{second=0}} diff c:[build/second]
        10110 outer idle
        end inner: idle; view = disk; reference = disk
        end outer: idle; view = disk; reference = disk
        ",
    );
}

/// A watch at `x/build/out`; `build` holds `aaa` and `zzz` beside the anchor unless `alone`. The
/// path is removed at 3500 by `removal`, and made again: `build` at 5500, `out` at `out`.
fn made_again(alone: bool, removal: &[Op], out: u64) -> Scenario {
    let tree = Scenario::new()
        .with(Op::mkdir("x"))
        .with(Op::mkdir("x/build"))
        .with(Op::mkdir("x/build/out"));
    let tree = if alone {
        tree
    } else {
        tree.with(Op::write("x/build/aaa", 0)).with(Op::write("x/build/zzz", 0))
    };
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

/// H10: the anchor alone in its parent, the parent made again two seconds before the anchor.
#[test]
fn h10_a_watched_path_made_again_under_its_parent_claim() {
    made_again(true, &[Op::remove_all("x/build")], 7500).run().pins(
        "
        8 idle
        1504 #1 held {first=0} diff c:[first]
        1806 idle
        3500 pending
        8004 #2 held {} diff d:[first]
        8306 idle
        10504 #3 held {second=0} diff c:[second]
        10806 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// The path made again in one `mkdir -p`.
#[test]
fn h10_a_watched_path_made_again_at_once_its_siblings_removed_first() {
    made_again(false, &sibling_first(), 5500).run().pins(
        "
        8 idle
        1504 #1 held {first=0} diff c:[first]
        1806 idle
        3500 pending
        6006 #2 held {} diff d:[first]
        6308 idle
        8504 #3 held {second=0} diff c:[second]
        8806 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn h10_a_watched_path_made_again_at_once_its_anchor_removed_first() {
    made_again(
        false,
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
        1806 idle
        3500 pending
        6006 #2 held {} diff d:[first]
        6308 idle
        8504 #3 held {second=0} diff c:[second]
        8806 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn h10_a_watched_path_made_again_at_once_by_rm_rf() {
    made_again(false, &[Op::remove_all("x/build")], 5500).run().pins(
        "
        8 idle
        1504 #1 held {first=0} diff c:[first]
        1806 idle
        3500 pending
        6006 #2 held {} diff d:[first]
        6308 idle
        8504 #3 held {second=0} diff c:[second]
        8806 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// The path made again in two steps, two seconds apart.
#[test]
fn h10_a_watched_path_made_again_in_two_steps() {
    made_again(false, &sibling_first(), 7500).run().pins(
        "
        8 idle
        1504 #1 held {first=0} diff c:[first]
        1806 idle
        3500 pending
        8004 #2 held {} diff d:[first]
        8306 idle
        10504 #3 held {second=0} diff c:[second]
        10806 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// An inner watch at `w/build`; an outer watch at `w` attaches at 1000. After the drain of the
/// instant its cold Seed's answer is stepped in, `build` is replaced; a file is made in the new
/// `build` at 4000.
#[test]
fn h10_an_inner_anchor_replaced_before_the_outer_commits_it() {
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
            2308 inner idle
            2310 outer #1 held {build/{}} diff c:[build] d:[build,build/f]
            2612 outer idle
            5004 inner #2 held {g=1} diff c:[g]
            5306 inner idle
            5308 outer #2 held {build/{g=1}} diff c:[build/g]
            5610 outer idle
            end inner: idle; view = disk; reference = disk
            end outer: idle; view = disk; reference = disk
            ",
        );
}

/// `app.log` renamed away at 1000 while its writer goes on, a byte every 200 ms to 3000.
fn renamed_while_written(scenario: Scenario) -> Scenario {
    scenario.with(Op::write("w/app.log", 1)).at(1000, Op::rename("w/app.log", "w/app.log.1")).every(
        1200,
        3000,
        200,
        &Op::append("w/app.log.1", 1),
    )
}

#[test]
fn h10_a_renamed_log_whose_writer_goes_on() {
    renamed_while_written(w(DEFAULT)).run().pins(
        "
        4 idle
        4002 #1 held {app.log.1=11} diff r:[app.log>app.log.1]
        4304 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn h10_a_renamed_log_whose_writer_goes_on_under_two_watches() {
    renamed_while_written(w(DEFAULT).watch(Watch::at("w").named("w2").max_settle(9000)))
        .run()
        .pins(
            "
            4 w idle
            4 w2 idle
            4002 w #1 held {app.log.1=11} diff r:[app.log>app.log.1]
            4002 w2 #1 held {app.log.1=11} diff r:[app.log>app.log.1]
            4304 w idle
            4304 w2 idle
            end w: idle; view = disk; reference = disk
            end w2: idle; view = disk; reference = disk
            ",
        );
}

/// A second watch at `w`, `late`, attaches at 1000; the rename lands after the drain of the instant
/// its cold Seed's answer is stepped in, so its read predates the rename.
#[test]
fn h10_a_renamed_log_whose_writer_goes_on_beside_a_watch_whose_read_predates_it() {
    w(DEFAULT)
        .watch(Watch::at("w").named("late").max_settle(9000).attached(1000))
        .with(Op::write("w/app.log", 1))
        .after_drain(At::read_by("late", "w/app.log", 1), Op::rename("w/app.log", "w/app.log.1"))
        .every(1200, 3000, 200, &Op::append("w/app.log.1", 1))
        .run()
        .pins(
            "
            4 w idle
            4002 w #1 held {app.log.1=11} diff r:[app.log>app.log.1]
            4002 late #1 held {app.log.1=11} diff r:[app.log>app.log.1]
            4304 w idle
            4304 late idle
            end w: idle; view = disk; reference = disk
            end late: idle; view = disk; reference = disk
            ",
        );
}

/// `f` renamed away at 1000 and back at 1500, then appended at 5000: the commit that still shows it
/// asks for its watch again, which still stands on it.
fn renamed_away_and_back(scenario: Scenario) -> Scenario {
    scenario
        .with(Op::write("w/f", 1))
        .at(1000, Op::rename("w/f", "w/g"))
        .at(1500, Op::rename("w/g", "w/f"))
        .at(5000, Op::append("w/f", 1))
        .until(9000)
}

#[test]
fn a_watched_file_renamed_away_and_back() {
    renamed_away_and_back(w(DEFAULT)).run().pins(
        "
        4 idle
        2502 idle
        6002 #1 held {f=2} diff m:[f]
        6304 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn a_watched_file_renamed_away_and_back_per_file() {
    renamed_away_and_back(on(Watch::at("w").per_file())).run().pins(
        "
        4 idle
        2502 idle
        6002 #1 held {f=2} per-file[f]
        6304 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// `f` removed at 1000 and made again at `again`, then appended at 5000, under a per-file watch.
/// Where the file system hands the freed inode number back, as ext4 does, the new file is the view's
/// own entry modified, and only the commit's ask for its departed slot watches it again.
fn file_made_again(again: u64) -> Scenario {
    on(Watch::at("w").per_file())
        .with(Op::write("w/f", 1))
        .at(1000, Op::remove("w/f"))
        .at(again, Op::write("w/f", 2))
        .at(5000, Op::append("w/f", 1))
        .until(9000)
}

#[test]
fn a_watched_file_made_again_at_once_per_file() {
    file_made_again(1000).run().pins(
        "
        4 idle
        2004 #1 held {f=2} per-file[f]
        2306 idle
        6002 #2 held {f=3} per-file[f]
        6304 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn a_watched_file_made_again_in_two_drains_per_file() {
    file_made_again(1500).run().pins(
        "
        4 idle
        2504 #1 held {f=2} per-file[f]
        2806 idle
        6002 #2 held {f=3} per-file[f]
        6304 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// `d` removed at 1000 and made again at `again`, then a file made in it at 5000, under a per-file
/// watch that hears arrivals. An empty directory made again under its freed number answers at the
/// view's own hash: no first-seen entry reopens the window there.
fn directory_made_again(again: u64) -> Scenario {
    on(Watch::at("w").per_file().events(DEFAULT))
        .with(Op::mkdir("w/d"))
        .at(1000, Op::remove_all("w/d"))
        .at(again, Op::mkdir("w/d"))
        .at(5000, Op::write("w/d/x", 1))
        .until(9000)
}

/// Where `d` is made again under its freed number, the look's commit shows nothing at `d` and the
/// burst rests a walk sooner than where `d` is first seen. On a file system that hands the number
/// back (ext4), whether `d` takes it is not the row's to say: another test's allocation between the
/// removal and the making can take it first.
#[test]
fn a_watched_directory_made_again_at_once_per_file() {
    let answer = directory_made_again(1000).run();
    let rest = match answer.to_string().lines().nth(1) {
        Some("2002 idle") if hands_a_freed_number_back() => "2002 idle",
        _ => "2004 idle",
    };
    let pin = [
        "4 idle",
        rest,
        "6004 #1 held {d/{x=1}} per-file[d/x]",
        "6306 idle",
        "end: idle; view = disk; reference = disk",
    ];
    answer.pins(&pin.join("\n"));
}

/// Whether the file system the world roots at hands a freed inode number back to a directory made
/// again at once in the same parent, as [`directory_made_again`] does it: in any of 16 tries, since
/// one try can lose the number to another test's allocation.
fn hands_a_freed_number_back() -> bool {
    use std::os::unix::fs::MetadataExt;
    let parent = tempfile::tempdir().expect("a scratch directory beside the world's root");
    let d = parent.path().join("d");
    let made = || {
        std::fs::create_dir(&d).expect("made");
        let number = std::fs::metadata(&d).expect("read").ino();
        std::fs::remove_dir(&d).expect("removed");
        number
    };
    (0..16).any(|_| made() == made())
}

#[test]
fn a_watched_directory_made_again_in_two_drains_per_file() {
    directory_made_again(1500).run().pins(
        "
        4 idle
        2504 idle
        6004 #1 held {d/{x=1}} per-file[d/x]
        6306 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// `x` made at 1000 under a watch that has never run, and its note lost to an overflow.
#[test]
fn an_overflow_losing_a_change_on_a_watch_that_never_ran() {
    w(DEFAULT).at(1000, Op::write("w/x", 1)).overflow(1000).run().pins(
        "
        4 idle
        2004 #1 held {x=1} diff c:[x]
        2306 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// A per-file watch that has run; `x` made at 5000, and its note lost to an overflow.
#[test]
fn an_overflow_losing_a_change_on_a_per_file_watch_that_ran() {
    primed(on(Watch::at("w").per_file().events(DEFAULT)))
        .at(5000, Op::write("w/x", 1))
        .overflow(5000)
        .run()
        .pins(
            "
            4 idle
            2004 #1 held {prime.txt=1} per-file[prime.txt]
            2306 idle
            6004 #2 held {prime.txt=1 x=1} per-file[x]
            6306 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// Two watches that have run, an outer at `w` and an inner at `w/in`; `in/x` made at 5000, and its
/// note lost to an overflow.
#[test]
fn an_overflow_losing_a_change_under_an_inner_and_an_outer_watch() {
    Scenario::new()
        .with(Op::mkdir("w"))
        .with(Op::mkdir("w/in"))
        .watch(Watch::at("w").events(DEFAULT))
        .watch(Watch::at("w/in").named("in").events(DEFAULT))
        .at(1000, Op::write("w/in/trig", 1))
        .at(5000, Op::write("w/in/x", 1))
        .overflow(5000)
        .run()
        .pins(
            "
            4 w idle
            6 in idle
            2004 in #1 held {trig=1} diff c:[trig]
            2306 in idle
            2308 w #1 held {in/{trig=1}} diff c:[in/trig]
            2610 w idle
            6004 in #2 held {trig=1 x=1} diff c:[x]
            6306 in idle
            6308 w #2 held {in/{trig=1 x=1}} diff c:[in/x]
            6610 w idle
            end w: idle; view = disk; reference = disk
            end in: idle; view = disk; reference = disk
            ",
        );
}

/// An outer watch at `w` and an inner one at `w/in`: `in/x` made at 1000, and the inner watch
/// detached at 1200, while its burst is under way.
#[test]
fn an_inner_watch_detached_mid_burst_under_an_outer() {
    Scenario::new()
        .with(Op::mkdir("w"))
        .with(Op::write("w/a", 1))
        .with(Op::mkdir("w/in"))
        .with(Op::write("w/in/b", 1))
        .watch(Watch::at("w").events(DEFAULT))
        .watch(Watch::at("w/in").named("in").events(DEFAULT).detached(1200))
        .at(1000, Op::write("w/in/x", 1))
        .run()
        .pins(
            "
            4 w idle
            6 in idle
            2004 w #1 held {a=1 in/{b=1 x=1}} diff c:[in/x]
            2004 in gone
            2306 w idle
            end w: idle; view = disk; reference = disk
            ",
        );
}
