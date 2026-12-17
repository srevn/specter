//! While the command runs.

use super::{DEFAULT, STRUCTURE, hung, on, per_volume, replacing, running_for_two_seconds, watch};
use specter_bin::testkit::world::{At, Command, Op, Scenario, Watch};
use specter_core::ClassSet;

/// Another program appends while a six-second command runs.
#[test]
fn a_change_while_the_command_runs() {
    (0..15)
        .fold(watch(DEFAULT), |s, i| s.at(At::fire(1, 1000 + 200 * i), Op::append("w/big.bin", 1)))
        .with(Op::write("w/big.bin", 0))
        .at(1000, Op::write("w/trigger.txt", 1))
        .command(1, Command::lasting(6000))
        .run()
        .pins(
            "
            2 idle
            2004 #1 held {big.bin=0 trigger.txt=1} diff c:[trigger.txt]
            8006 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

#[test]
fn the_command_writes_its_own_tree() {
    watch(DEFAULT)
        .at(1000, Op::write("w/trig", 1))
        .at(At::fire(1, 50), Op::mkdir("w/cmdout"))
        .at(At::fire(1, 60), Op::write("w/cmdout/log.txt", 1))
        .run()
        .pins(
            "
            2 idle
            2004 #1 held {trig=1} diff c:[trig]
            2306 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// A command lasting two seconds that makes `ops` `after` ms into each of its first four runs.
fn on_each_run(scenario: Scenario, after: u64, ops: &[Op]) -> Scenario {
    (1..=4).fold(scenario, |built, nth| {
        ops.iter().fold(built.command(nth, Command::lasting(2000)), |built, op| {
            built.at(At::fire(nth, after), op.clone())
        })
    })
}

/// A save of `file`: a temporary written and renamed over it.
fn saved(file: &str) -> [Op; 2] {
    let temp = format!("{file}.tmp");
    [Op::write(temp.as_str(), 5), Op::rename(temp.as_str(), file)]
}

/// `f` appended at 1000 under two watches of one mask, and saved by the first watch's command `after`
/// ms into each run.
fn saved_under_two_watches(after: u64) -> Scenario {
    let watches = watch(DEFAULT)
        .with(Op::write("w/f", 10))
        .watch(Watch::at("w").named("w2").max_settle(9000))
        .at(1000, Op::append("w/f", 1));
    on_each_run(watches, after, &saved("w/f"))
}

#[test]
fn a_command_saving_its_file_under_two_watches_of_one_mask() {
    saved_under_two_watches(100).run().pins(
        "
        2 w idle
        2 w2 idle
        2002 w #1 held {f=11} diff m:[f]
        2002 w2 #1 held {f=11} diff m:[f]
        2304 w2 idle
        4004 w idle
        end w: idle; view = disk; reference = disk
        end w2: idle; view = disk; reference = disk
        ",
    );
}

/// The save lands a millisecond before the exit.
#[test]
fn a_command_saving_its_file_as_it_exits_under_two_watches_of_one_mask() {
    saved_under_two_watches(1999).run().pins(
        "
        2 w idle
        2 w2 idle
        2002 w #1 held {f=11} diff m:[f]
        2002 w2 #1 held {f=11} diff m:[f]
        2302 w2 idle
        4004 w idle
        5005 w2 #2 held {f=5} diff c:[f] d:[f]
        5305 w2 idle
        end w: idle; view = disk; reference = disk
        end w2: idle; view = disk; reference = disk
        ",
    );
}

/// `one` and `two` at `w`, of one mask: `trig` made at 1000. At the first run `one`'s command,
/// lasting 300 ms, makes `one` 150 ms in, and `two`'s, lasting two seconds, makes `two` a second
/// in: each run takes in what is written while it runs, so `two`'s write, after `one`'s run ends,
/// runs `one` again.
#[test]
fn commands_lasting_apart_writing_under_two_watches_of_one_mask() {
    on(Watch::at("w").named("one"))
        .watch(Watch::at("w").named("two"))
        .at(1000, Op::write("w/trig", 1))
        .at(At::fire_of("one", 1, 150), Op::write("w/one", 1))
        .command_of("two", 1, Command::lasting(2000))
        .at(At::fire_of("two", 1, 1000), Op::write("w/two", 1))
        .run()
        .pins(
            "
            2 one idle
            2 two idle
            2004 one #1 held {trig=1} diff c:[trig]
            2004 two #1 held {trig=1} diff c:[trig]
            2306 one idle
            4006 two idle
            4008 one #2 held {one=1 trig=1 two=1} diff c:[two]
            4308 one idle
            end one: idle; view = disk; reference = disk
            end two: idle; view = disk; reference = disk
            ",
        );
}

/// An outer watch at `w` and an inner one at `w/in`: `in/f` appended at 1000, and saved by the outer
/// watch's command 100 ms into each run.
#[test]
fn a_command_saving_a_file_an_inner_watch_holds() {
    let watches = Scenario::new()
        .with(Op::mkdir("w"))
        .with(Op::mkdir("w/in"))
        .with(Op::write("w/in/f", 10))
        .watch(Watch::at("w").events(DEFAULT))
        .watch(Watch::at("w/in").named("in").events(DEFAULT))
        .at(1000, Op::append("w/in/f", 1));
    on_each_run(watches, 100, &saved("w/in/f")).run().pins(
        "
        2 in idle
        2 w idle
        2002 in #1 held {f=11} diff m:[f]
        2302 in idle
        2305 w #1 held {in/{f=11}} diff m:[in/f]
        3409 in #2 held {f=5} diff c:[f] d:[f]
        3709 in idle
        4307 w idle
        end w: idle; view = disk; reference = disk
        end in: idle; view = disk; reference = disk
        ",
    );
}

/// `trig` at 1000 and `late` at 10000; half a second into each run the command replaces the watched
/// directory with one holding `out`.
#[test]
fn a_command_making_its_anchor_again_on_each_run() {
    let triggered = watch(DEFAULT)
        .at(1000, Op::write("w/trig", 1))
        .at(10_000, Op::write("w/late", 1))
        .until(15_000);
    on_each_run(triggered, 500, &replacing("w", &["out"])).run().pins(
        "
        2 idle
        2004 #1 held {trig=1} diff c:[trig]
        4006 idle
        11004 #2 held {late=1 out=1} diff c:[late]
        13006 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// A file watch on `f`, appended at 1000 and at 10000, whose command saves `f` 100 ms into each run.
#[test]
fn a_command_saving_the_file_it_watches() {
    let watched = Scenario::new()
        .with(Op::write("f", 10))
        .watch(Watch::at("f"))
        .at(1000, Op::append("f", 1))
        .at(10_000, Op::append("f", 1))
        .until(15_000);
    on_each_run(watched, 100, &saved("f")).run().pins(
        "
        2 idle
        2002 #1 held file=11 diff m:[.]
        4004 idle
        11002 #2 held file=6 diff m:[.]
        13004 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// `sub/wo.log` may not be opened (mode 0200), so its watch is refused; the command appends to it
/// 100 and 500 ms in.
#[test]
fn a_command_appending_to_a_file_whose_watch_was_refused_in_a_subdirectory() {
    running_for_two_seconds(
        watch(DEFAULT)
            .with(Op::mkdir("w/sub"))
            .with(Op::write("w/sub/wo.log", 1))
            .with(Op::chmod("w/sub/wo.log", 0o200)),
    )
    .at(At::fire(1, 100), Op::append("w/sub/wo.log", 1))
    .at(At::fire(1, 500), Op::append("w/sub/wo.log", 1))
    .run()
    .pins(
        "
        2 idle
        2004 #1 held {sub/{wo.log=1} trig=1} diff c:[trig]
        4006 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// `wo.log`, appended to 100 ms in.
#[test]
fn a_command_appending_to_a_file_whose_watch_was_refused_at_the_top_level() {
    running_for_two_seconds(
        watch(DEFAULT).with(Op::write("w/wo.log", 1)).with(Op::chmod("w/wo.log", 0o200)),
    )
    .at(At::fire(1, 100), Op::append("w/wo.log", 1))
    .run()
    .pins(
        "
        2 idle
        2004 #1 held {trig=1 wo.log=1} diff c:[trig]
        4006 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// The command makes `ro` 100 ms in, takes its read permission away 10 ms later and appends to it
/// 200 ms after that; another program appends to it 400 ms after the exit, which nothing tells while
/// the watch rests.
#[test]
fn a_command_making_a_file_whose_watch_is_refused() {
    running_for_two_seconds(watch(DEFAULT))
        .at(At::fire(1, 100), Op::write("w/ro", 1))
        .at(At::fire(1, 110), Op::chmod("w/ro", 0o200))
        .at(At::fire(1, 300), Op::append("w/ro", 1))
        .at(At::exit(1, 400), Op::append("w/ro", 1))
        .run()
        .pins(
            "
            2 idle
            2004 #1 held {trig=1} diff c:[trig]
            4006 idle
            end: idle; disk {ro=3 trig=1}; view {ro=2 trig=1}; reference {ro=2 trig=1}
            ",
        );
}

/// The command opens `d/a.txt` with `O_TRUNC` 100 ms in, and writes nothing.
#[test]
fn a_command_truncating_a_file() {
    running_for_two_seconds(watch(DEFAULT).with(Op::mkdir("w/d")).with(Op::write("w/d/a.txt", 13)))
        .at(At::fire(1, 100), Op::truncate("w/d/a.txt"))
        .run()
        .pins(
            "
            2 idle
            2004 #1 held {d/{a.txt=13} trig=1} diff c:[trig]
            4006 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// The command sets both of `d/f.txt`'s stamps to now, 100 ms in.
#[test]
fn a_command_touching_a_file() {
    running_for_two_seconds(watch(DEFAULT).with(Op::mkdir("w/d")).with(Op::write("w/d/f.txt", 4)))
        .at(At::fire(1, 100), Op::touch("w/d/f.txt"))
        .run()
        .pins(
            "
            2 idle
            2004 #1 held {d/{f.txt=4} trig=1} diff c:[trig]
            4006 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// `d/t` in `scenario`'s tree; 100 ms in, the command writes `temp`, and renames it over `d/t` a
/// millisecond later.
fn renamed_over_a_watched_file(scenario: Scenario, temp: &str) -> Scenario {
    running_for_two_seconds(scenario.with(Op::mkdir("w/d")).with(Op::write("w/d/t", 1)))
        .at(At::fire(1, 100), Op::write(temp, 5))
        .at(At::fire(1, 101), Op::rename(temp, "w/d/t"))
}

#[test]
fn a_command_renaming_over_a_watched_file_from_the_same_directory() {
    renamed_over_a_watched_file(watch(DEFAULT), "w/d/t.new").run().pins(
        "
        2 idle
        2004 #1 held {d/{t=1} trig=1} diff c:[trig]
        4006 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn a_command_renaming_over_a_watched_file_from_another_directory() {
    renamed_over_a_watched_file(watch(DEFAULT).with(Op::mkdir("w/e")), "w/e/t.tmp").run().pins(
        "
        2 idle
        2004 #1 held {d/{t=1} e/{} trig=1} diff c:[trig]
        4006 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn a_command_renaming_over_a_watched_file_from_outside_the_tree() {
    renamed_over_a_watched_file(watch(DEFAULT), "t.out").run().pins(
        "
        2 idle
        2004 #1 held {d/{t=1} trig=1} diff c:[trig]
        4006 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// The command moves `s1/a` to `s2/a` 100 ms in, and appends to it 300 and 500 ms in.
#[test]
fn a_command_moving_a_file_across_directories() {
    running_for_two_seconds(
        watch(DEFAULT).with(Op::mkdir("w/s1")).with(Op::mkdir("w/s2")).with(Op::write("w/s1/a", 1)),
    )
    .at(At::fire(1, 100), Op::rename("w/s1/a", "w/s2/a"))
    .at(At::fire(1, 300), Op::append("w/s2/a", 1))
    .at(At::fire(1, 500), Op::append("w/s2/a", 1))
    .run()
    .pins(
        "
        2 idle
        2004 #1 held {s1/{a=1} s2/{} trig=1} diff c:[trig]
        4006 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// The command moves `s1/dd` to `s2/dd` 100 ms in, then appends to `dd/f`, makes `dd/new` and appends
/// to `dd/e/g`, a tenth of a second apart.
#[test]
fn a_command_moving_a_directory_across_directories() {
    running_for_two_seconds(
        watch(DEFAULT)
            .with(Op::mkdir("w/s1"))
            .with(Op::mkdir("w/s1/dd"))
            .with(Op::mkdir("w/s1/dd/e"))
            .with(Op::write("w/s1/dd/f", 1))
            .with(Op::write("w/s1/dd/e/g", 1))
            .with(Op::mkdir("w/s2")),
    )
    .at(At::fire(1, 100), Op::rename("w/s1/dd", "w/s2/dd"))
    .at(At::fire(1, 300), Op::append("w/s2/dd/f", 1))
    .at(At::fire(1, 400), Op::write("w/s2/dd/new", 1))
    .at(At::fire(1, 500), Op::append("w/s2/dd/e/g", 1))
    .run()
    .pins(
        "
        2 idle
        2004 #1 held {s1/{dd/{e/{g=1} f=1}} s2/{} trig=1} diff c:[trig]
        4006 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// The command moves `d` out of the watched tree 100 ms in, writes below it there, and moves it back
/// 200 ms later.
#[test]
fn a_command_moving_a_directory_out_and_back() {
    running_for_two_seconds(
        watch(DEFAULT)
            .with(Op::mkdir("w/d"))
            .with(Op::mkdir("w/d/e"))
            .with(Op::write("w/d/f", 1))
            .with(Op::write("w/d/e/g", 1)),
    )
    .at(At::fire(1, 100), Op::rename("w/d", "d.out"))
    .at(At::fire(1, 200), Op::append("d.out/f", 1))
    .at(At::fire(1, 250), Op::write("d.out/n", 1))
    .at(At::fire(1, 260), Op::append("d.out/e/g", 1))
    .at(At::fire(1, 300), Op::rename("d.out", "w/d"))
    .run()
    .pins(
        "
        2 idle
        2004 #1 held {d/{e/{g=1} f=1} trig=1} diff c:[trig]
        4006 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// The command renames `p/d` to `p/d2` 100 ms in, and appends to `d2/e/g` 200 ms later.
#[test]
fn a_command_renaming_a_directory_in_place() {
    running_for_two_seconds(
        watch(DEFAULT)
            .with(Op::mkdir("w/p"))
            .with(Op::mkdir("w/p/d"))
            .with(Op::mkdir("w/p/d/e"))
            .with(Op::write("w/p/d/f", 1))
            .with(Op::write("w/p/d/e/g", 1)),
    )
    .at(At::fire(1, 100), Op::rename("w/p/d", "w/p/d2"))
    .at(At::fire(1, 300), Op::append("w/p/d2/e/g", 1))
    .run()
    .pins(
        "
        2 idle
        2004 #1 held {p/{d/{e/{g=1} f=1}} trig=1} diff c:[trig]
        4006 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// The command gives `d/f.txt` the second name `d/f2` 100 ms in, and removes it 200 ms later.
#[test]
fn a_command_making_and_removing_a_second_link() {
    running_for_two_seconds(watch(DEFAULT).with(Op::mkdir("w/d")).with(Op::write("w/d/f.txt", 4)))
        .at(At::fire(1, 100), Op::link("w/d/f.txt", "w/d/f2"))
        .at(At::fire(1, 300), Op::remove("w/d/f2"))
        .run()
        .pins(
            "
            2 idle
            2004 #1 held {d/{f.txt=4} trig=1} diff c:[trig]
            4006 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// `d/f.txt` has a second name, `f.out`, outside the watched tree; the command appends through it
/// 100 ms in.
#[test]
fn a_command_writing_a_file_through_its_name_outside_the_tree() {
    running_for_two_seconds(
        watch(DEFAULT)
            .with(Op::mkdir("w/d"))
            .with(Op::write("w/d/f.txt", 4))
            .with(Op::link("w/d/f.txt", "f.out")),
    )
    .at(At::fire(1, 100), Op::append("f.out", 1))
    .run()
    .pins(
        "
        2 idle
        2004 #1 held {d/{f.txt=4} trig=1} diff c:[trig]
        4006 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// `a/f` has a second name, `b/g`, which inotify refuses a watch of its own; the command appends
/// through it 100 ms in.
#[test]
fn a_command_writing_a_file_through_its_name_in_another_directory() {
    running_for_two_seconds(
        watch(DEFAULT)
            .with(Op::mkdir("w/a"))
            .with(Op::mkdir("w/b"))
            .with(Op::write("w/a/f", 4))
            .with(Op::link("w/a/f", "w/b/g")),
    )
    .at(At::fire(1, 100), Op::append("w/b/g", 1))
    .run()
    .pins(
        "
        2 idle
        2004 #1 held {a/{f=4} b/{g=4} trig=1} diff c:[trig]
        4006 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// The command writes `d/m.bin` through a shared mapping 100 ms in.
#[test]
fn a_command_writing_a_file_through_a_mapping() {
    running_for_two_seconds(watch(DEFAULT).with(Op::mkdir("w/d")).with(Op::write("w/d/m.bin", 10)))
        .at(At::fire(1, 100), Op::map_write("w/d/m.bin"))
        .run()
        .pins(per_volume(
            "
            2 idle
            2004 #1 held {d/{m.bin=10} trig=1} diff c:[trig]
            4006 idle
            end: idle; view = disk; reference = disk
            ",
            "
            2 idle
            2004 #1 held {d/{m.bin=10} trig=1} diff c:[trig]
            4004 idle
            end: idle; disk {d/{m.bin=10} trig=1}; view ~ disk; reference ~ disk
            ",
        ));
}

/// A file watch on `f`, appended at 1000, whose two-second command writes `f` through a shared
/// mapping 100 ms in.
#[test]
fn a_command_writing_the_file_it_watches_through_a_mapping() {
    Scenario::new()
        .with(Op::write("f", 10))
        .watch(Watch::at("f"))
        .at(1000, Op::append("f", 1))
        .command(1, Command::lasting(2000))
        .at(At::fire(1, 100), Op::map_write("f"))
        .run()
        .pins(per_volume(
            "
            2 idle
            2002 #1 held file=11 diff m:[.]
            4004 idle
            end: idle; view = disk; reference = disk
            ",
            "
            2 idle
            2002 #1 held file=11 diff m:[.]
            4002 idle
            end: idle; disk file=11; view ~ disk; reference ~ disk
            ",
        ));
}

/// The command makes `out/a/b/c` 50 to 80 ms in, appends to it at 500 and makes `out/a/x` at 600:
/// of it all, only `out`'s arrival is told while the command runs.
#[test]
fn a_command_writing_at_depth_in_a_directory_it_made() {
    running_for_two_seconds(watch(DEFAULT))
        .at(At::fire(1, 50), Op::mkdir("w/out"))
        .at(At::fire(1, 60), Op::mkdir("w/out/a"))
        .at(At::fire(1, 70), Op::mkdir("w/out/a/b"))
        .at(At::fire(1, 80), Op::write("w/out/a/b/c", 1))
        .at(At::fire(1, 500), Op::append("w/out/a/b/c", 1))
        .at(At::fire(1, 600), Op::write("w/out/a/x", 1))
        .run()
        .pins(
            "
            2 idle
            2004 #1 held {trig=1} diff c:[trig]
            4006 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// The command appends to `a/b/f` 100 ms in and makes `c/d/n` 100 ms later; `e/h` stands beside.
#[test]
fn a_command_writing_deep_in_two_distant_branches() {
    running_for_two_seconds(
        watch(DEFAULT)
            .with(Op::mkdir("w/a"))
            .with(Op::mkdir("w/a/b"))
            .with(Op::mkdir("w/c"))
            .with(Op::mkdir("w/c/d"))
            .with(Op::mkdir("w/e"))
            .with(Op::write("w/a/b/f", 1))
            .with(Op::write("w/c/d/g", 1))
            .with(Op::write("w/e/h", 1)),
    )
    .at(At::fire(1, 100), Op::append("w/a/b/f", 1))
    .at(At::fire(1, 200), Op::write("w/c/d/n", 1))
    .run()
    .pins(
        "
        2 idle
        2004 #1 held {a/{b/{f=1}} c/{d/{g=1}} e/{h=1} trig=1} diff c:[trig]
        4006 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// The command makes `d` again 100 ms in, alike: a new directory holding `f` and `g`, one byte each,
/// is made beside it, the old one removed and the new one moved to its name.
#[test]
fn a_command_making_a_directory_again() {
    let watched = running_for_two_seconds(
        watch(DEFAULT)
            .with(Op::mkdir("w/d"))
            .with(Op::write("w/d/f", 1))
            .with(Op::write("w/d/g", 1)),
    );
    replacing("w/d", &["f", "g"])
        .into_iter()
        .fold(watched, |s, op| s.at(At::fire(1, 100), op))
        .run()
        .pins(
            "
            2 idle
            2004 #1 held {d/{f=1 g=1} trig=1} diff c:[trig]
            4006 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// The command moves `w` away 100 ms in, and moves `w2`, made beside it before the attach, to its
/// name.
#[test]
fn a_command_swapping_its_anchor_by_two_renames() {
    running_for_two_seconds(
        watch(DEFAULT)
            .with(Op::write("w/a", 1))
            .with(Op::mkdir("w2"))
            .with(Op::write("w2/a", 3))
            .with(Op::write("w2/b", 1)),
    )
    .at(At::fire(1, 100), Op::rename("w", "w.old"))
    .at(At::fire(1, 100), Op::rename("w2", "w"))
    .run()
    .pins(
        "
        2 idle
        2004 #1 held {a=1 trig=1} diff c:[trig]
        4006 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// A per-file watch: `d/a` made at 1000, and its two-second command moves the file to `to` 100 ms in.
fn moved_by_its_per_file_run(scenario: Scenario, to: &str) -> Scenario {
    scenario
        .at(1000, Op::write("w/d/a", 1))
        .command(1, Command::lasting(2000))
        .at(At::fire(1, 100), Op::rename("w/d/a", to))
}

#[test]
fn a_per_file_run_moving_its_file_out_of_the_tree() {
    moved_by_its_per_file_run(on(Watch::at("w").per_file()).with(Op::mkdir("w/d")), "a.out")
        .run()
        .pins(
            "
            2 idle
            2004 #1 held {d/{a=1}} per-file[d/a]
            4006 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

#[test]
fn a_per_file_run_moving_its_file_to_another_directory() {
    let watched = on(Watch::at("w").per_file()).with(Op::mkdir("w/d")).with(Op::mkdir("w/e"));
    moved_by_its_per_file_run(watched, "w/e/a").run().pins(
        "
        2 idle
        2004 #1 held {d/{a=1} e/{}} per-file[d/a]
        4006 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// The command appends to `d/f` in place 100 ms in, under a mask that hears no content.
#[test]
fn a_command_appending_in_place_structure_only() {
    running_for_two_seconds(watch(STRUCTURE).with(Op::mkdir("w/d")).with(Op::write("w/d/f", 1)))
        .at(At::fire(1, 100), Op::append("w/d/f", 1))
        .run()
        .pins(
            "
            2 idle
            2004 #1 held {d/{f=1} trig=1} diff c:[trig]
            4006 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// The command makes `d/n` 100 ms in, under a mask that hears no structure: an append to `d/f` at
/// 1000 runs it.
#[test]
fn a_command_creating_a_file_content_only() {
    watch(ClassSet::CONTENT)
        .with(Op::mkdir("w/d"))
        .with(Op::write("w/d/f", 1))
        .at(1000, Op::append("w/d/f", 1))
        .command(1, Command::lasting(2000))
        .at(At::fire(1, 100), Op::write("w/d/n", 1))
        .run()
        .pins(
            "
            2 idle
            2002 #1 held {d/{f=2}} diff m:[d/f]
            4004 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// An outer watch at `w` and an inner one at `w/in` that settles in 300 ms: `a` made at 1000; the
/// outer's three-second command makes `in/t` 100 ms in, which runs the inner, whose one-second
/// command makes `in/out` and appends to `in/b` inside the outer's run.
#[test]
fn an_inner_watchs_command_writing_inside_an_outer_watchs_run() {
    Scenario::new()
        .with(Op::mkdir("w"))
        .with(Op::mkdir("w/in"))
        .with(Op::write("w/in/b", 1))
        .watch(Watch::at("w"))
        .watch(Watch::at("w/in").named("in").settle(300))
        .at(1000, Op::write("w/a", 1))
        .command(1, Command::lasting(3000))
        .at(At::fire(1, 100), Op::write("w/in/t", 1))
        .command_of("in", 1, Command::lasting(1000))
        .at(At::fire_of("in", 1, 100), Op::write("w/in/out", 1))
        .at(At::fire_of("in", 1, 200), Op::append("w/in/b", 1))
        .run()
        .pins(
            "
            2 in idle
            2 w idle
            2004 w #1 held {a=1 in/{b=1}} diff c:[a]
            2408 in #1 held {b=1 t=1} diff c:[t]
            3410 in idle
            5006 w idle
            end w: idle; view = disk; reference = disk
            end in: idle; view = disk; reference = disk
            ",
        );
}

/// `f` may not be opened (mode 0200), so its watch is refused; `trig` made at 1000, and the command,
/// lasting `lasts` ms, makes `f` readable 100 ms in and appends to it 100 ms later. A second watch
/// of `w`, under another mask and so on a Profile of its own, attaches at `attached`: its first read
/// binds `f`.
fn bound_by_a_second_watch(lasts: u64, attached: At) -> Scenario {
    watch(DEFAULT)
        .with(Op::write("w/f", 1))
        .with(Op::chmod("w/f", 0o200))
        .watch(Watch::at("w").named("w2").events(DEFAULT | ClassSet::METADATA).attached(attached))
        .at(1000, Op::write("w/trig", 1))
        .command(1, Command::lasting(lasts))
        .at(At::fire(1, 100), Op::chmod("w/f", 0o644))
        .at(At::fire(1, 200), Op::append("w/f", 1))
}

/// The bind lands while the command runs.
#[test]
fn a_second_watch_binding_a_file_the_command_wrote_while_it_runs() {
    bound_by_a_second_watch(3000, At::fire(1, 1000)).run().pins(
        "
        2 w idle
        2004 w #1 held {f=1 trig=1} diff c:[trig]
        3006 w2 idle
        5006 w idle
        end w: idle; view = disk; reference = disk
        end w2: idle; view = disk; reference = disk
        ",
    );
}

/// The bind lands while the read after the exit is in flight.
#[test]
fn a_second_watch_binding_a_file_the_command_wrote_at_its_exit() {
    bound_by_a_second_watch(2000, At::fire(1, 2000)).run().pins(
        "
        2 w idle
        2004 w #1 held {f=1 trig=1} diff c:[trig]
        4006 w2 idle
        4006 w idle
        end w: idle; view = disk; reference = disk
        end w2: idle; view = disk; reference = disk
        ",
    );
}

/// The bind lands once the first watch rests.
#[test]
fn a_second_watch_binding_a_file_the_command_wrote_just_after_its_exit() {
    bound_by_a_second_watch(2000, At::exit(1, 1)).run().pins(
        "
        2 w idle
        2004 w #1 held {f=1 trig=1} diff c:[trig]
        4006 w idle
        4007 w2 idle
        end w: idle; view = disk; reference = disk
        end w2: idle; view = disk; reference = disk
        ",
    );
}

/// The command never reports; a change that nets to nothing follows. The stop fails the run, so the
/// change runs its input again.
#[test]
fn the_command_never_reports() {
    hung(Watch::at("w"))
        .at(13_000, Op::write("w/tmp", 1))
        .at(13_100, Op::remove("w/tmp"))
        .run()
        .pins(
            "
        2 idle
        1504 #1 held {a=1 trig=1} diff c:[trig]
        9504 idle
        13602 #2 held {a=1 trig=1} diff c:[trig]
        13902 idle
        end: idle; view = disk; reference = disk
        ",
        );
}

/// The watch detached at 3000, while its command hangs: it is reaped as its command, stopped, ends.
#[test]
fn the_command_never_reports_detached_mid_run() {
    hung(Watch::at("w").detached(3000)).run().pins(
        "
        2 idle
        1504 #1 held {a=1 trig=1} diff c:[trig]
        9504 gone
        ",
    );
}

/// `a`, `b` and `c` made at 1000 under a per-file watch, `settle` 500 ms and `max_settle` 2 s; the
/// command never ends on `b`, is stopped at its deadline, and the file behind it runs. `c` appended
/// at 20000: `b`, its run failed, runs again beside it.
#[test]
fn the_command_never_reports_for_one_file_of_three() {
    on(Watch::at("w").per_file().settle(500).max_settle(2000))
        .at(1000, Op::write("w/a", 1))
        .at(1000, Op::write("w/b", 1))
        .at(1000, Op::write("w/c", 1))
        .command(1, Command::default().hung_for("b"))
        .at(20_000, Op::append("w/c", 1))
        .until(22_000)
        .run()
        .pins(
            "
            2 idle
            1504 #1 held {a=1 b=1 c=1} per-file[a,b,c]
            10104 idle
            20502 #2 held {a=1 b=1 c=2} per-file[b,c]
            21102 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// A per-file watch on `structure` alone, which holds no watch of its files, beside a second watch
/// of `w`: `a` and `b` made at 1000. The per-file run's first command moves `a` out of `w` 100 ms
/// in, and fails for it, each of its two commands lasting two seconds; the second watch's command
/// is over at 300 ms, and its read commits `w` without `a` while that run is in flight, reaping the
/// slot the failed Effect names, so the run keeps the whole subtree out of the baseline and `b` runs
/// again. `c` made at 8000, once the run rests.
#[test]
fn a_per_file_run_failing_for_the_file_it_moves_away_under_a_second_watch() {
    on(Watch::at("w").per_file().events(STRUCTURE))
        .watch(Watch::at("w").named("w2"))
        .at(1000, Op::write("w/a", 1))
        .at(1000, Op::write("w/b", 1))
        .command(1, Command::lasting(2000).failed_for("a"))
        .at(At::fire(1, 100), Op::rename("w/a", "a"))
        .command_of("w2", 1, Command::lasting(300))
        .at(8000, Op::write("w/c", 1))
        .run()
        .pins(
            "
            2 w idle
            2 w2 idle
            2004 w #1 held {a=1 b=1} per-file[a,b]
            2004 w2 #1 held {a=1 b=1} diff c:[a,b]
            2306 w2 idle
            6006 w idle
            9004 w #2 held {b=1 c=1} per-file[c,b]
            9004 w2 #2 held {b=1 c=1} diff c:[c]
            9304 w2 idle
            9606 w idle
            end w: idle; view = disk; reference = disk
            end w2: idle; view = disk; reference = disk
            ",
        );
}

/// A per-file watch on `structure` alone holds no watch of its files, beside a second watch of `w`
/// that is detached once it has read: `a` there at the attach, `t` made at 1000. Half a second into
/// the per-file command's three-second run `a` moves out of `w`, and the second watch commits `w`
/// without it, reaping its slot; `a` moves back at 2000, under its own number, before the per-file
/// watch reads. At 6000 `a` is appended and `c` made: `a` is in the per-file watch's diff, its slot
/// made again for the run.
#[test]
fn a_per_file_target_whose_slot_another_watch_reaped() {
    on(Watch::at("w").per_file().events(STRUCTURE))
        .with(Op::write("w/a", 1))
        .watch(Watch::at("w").named("w2").detached(At::fire(1, 1000)))
        .at(1000, Op::write("w/t", 1))
        .command(1, Command::lasting(3000))
        .command_of("w2", 1, Command::lasting(300))
        .at(At::fire(1, 500), Op::rename("w/a", "a"))
        .at(At::fire(1, 2000), Op::rename("a", "w/a"))
        .at(6000, Op::append("w/a", 1))
        .at(6000, Op::write("w/c", 1))
        .run()
        .pins(
            "
            2 w idle
            2 w2 idle
            2004 w #1 held {a=1 t=1} per-file[t]
            2004 w2 #1 held {a=1 t=1} diff c:[t]
            2304 w2 idle
            3506 w2 gone
            5006 w idle
            7004 w #2 held {a=2 c=1 t=1} per-file[a,c]
            7606 w idle
            end w: idle; view = disk; reference = disk
            ",
        );
}

/// `one` and `two`, of one mask, at `w`: `trig` made at 1000, and `two` detached at 2100, while its
/// run runs: it is gone at that run's end, and `one` runs alone at `new`, made at 6000.
#[test]
fn one_of_two_watches_of_one_mask_detached_mid_run() {
    on(Watch::at("w").named("one"))
        .watch(Watch::at("w").named("two").detached(2100))
        .at(1000, Op::write("w/trig", 1))
        .at(6000, Op::write("w/new", 1))
        .run()
        .pins(
            "
            2 one idle
            2 two idle
            2004 one #1 held {trig=1} diff c:[trig]
            2004 two #1 held {trig=1} diff c:[trig]
            2304 one idle
            2304 two gone
            7004 one #2 held {new=1 trig=1} diff c:[new]
            7304 one idle
            end one: idle; view = disk; reference = disk
            ",
        );
}

/// `one` at `w`: `trig` made at 1000, and `one` detached at 2100, while its command runs; `two`, of
/// its mask, attached at 2200, before the run ends, reads its own tree, and runs at `new`, made
/// at 6000.
#[test]
fn a_watch_detached_mid_run_and_another_of_its_mask_attached() {
    on(Watch::at("w").named("one").detached(2100))
        .watch(Watch::at("w").named("two").attached(2200))
        .at(1000, Op::write("w/trig", 1))
        .at(6000, Op::write("w/new", 1))
        .run()
        .pins(
            "
            2 one idle
            2004 one #1 held {trig=1} diff c:[trig]
            2202 two idle
            2304 one gone
            7004 two #1 held {new=1 trig=1} diff c:[new]
            7304 two idle
            end two: idle; view = disk; reference = disk
            ",
        );
}

/// `w`: `trig` made at 1000; `w` detached at 2100, while its four-second command runs, and attached
/// again at 2200, a watch that reads its own tree. The command makes `out` a second in, a change to
/// the new watch, which runs beside the old command; the old watch is gone at its run's end.
#[test]
fn a_watch_detached_mid_run_and_attached_again_before_its_command_writes() {
    on(Watch::at("w").detached(2100))
        .watch(Watch::at("w").attached(2200))
        .at(1000, Op::write("w/trig", 1))
        .command(1, Command::lasting(4000))
        .at(At::fire(1, 1000), Op::write("w/out", 1))
        .run()
        .pins(
            "
            2 idle
            2004 #1 held {trig=1} diff c:[trig]
            2202 idle
            4008 #2 held {out=1 trig=1} diff c:[out]
            4308 idle
            6004 gone
            end: idle; view = disk; reference = disk
            ",
        );
}

/// `f1` … `f5` made at 1000 under `watch`, per file, `settle` 500 ms and `max_settle` 2 s; each
/// file's command lasts two and a half seconds, so the run lasts longer than four `max_settle`.
fn five_long_commands(watch: Watch) -> Scenario {
    (1..=5)
        .fold(on(watch.per_file().settle(500).max_settle(2000)), |built, index| {
            built.at(1000, Op::write(format!("w/f{index}"), 1))
        })
        .command(1, Command::lasting(2500))
        .until(20_000)
}

/// `f6` made at 15000. Every file runs, each command its own deadline from its own start.
#[test]
fn a_per_file_run_longer_than_four_max_settle() {
    five_long_commands(Watch::at("w")).at(15_000, Op::write("w/f6", 1)).run().pins(
        "
        2 idle
        1504 #1 held {f1..f5=1} per-file[f1,f2,f3,f4,f5]
        14004 idle
        15504 #2 held {f1..f6=1} per-file[f6]
        15804 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// The watch detached at 3000, while its first command runs: it runs what it was handed, and is
/// reaped at its run's last completion.
#[test]
fn a_per_file_run_longer_than_four_max_settle_detached_mid_run() {
    five_long_commands(Watch::at("w").detached(3000)).run().pins(
        "
        2 idle
        1504 #1 held {f1..f5=1} per-file[f1,f2,f3,f4,f5]
        14004 gone
        ",
    );
}
