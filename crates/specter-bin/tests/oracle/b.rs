//! B: while the command runs.

use super::{DEFAULT, STRUCTURE, on, replacing, w};
use specter_bin::testkit::world::{At, Command, Op, Scenario, Watch};

/// Another program appends while a six-second command runs.
#[test]
fn b01_a_change_while_the_command_runs() {
    (0..15)
        .fold(w(DEFAULT), |s, i| s.at(At::fire(1, 1000 + 200 * i), Op::append("w/big.bin", 1)))
        .with(Op::write("w/big.bin", 0))
        .at(1000, Op::write("w/trigger.txt", 1))
        .command(1, Command::lasting(6000))
        .run()
        .pins(
            "
            4 idle
            2004 #1 held {big.bin=0 trigger.txt=1} diff c:[trigger.txt]
            8006 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

#[test]
fn b02_the_command_writes_its_own_tree() {
    w(DEFAULT)
        .at(1000, Op::write("w/trig", 1))
        .at(At::fire(1, 50), Op::mkdir("w/cmdout"))
        .at(At::fire(1, 60), Op::write("w/cmdout/log.txt", 1))
        .run()
        .pins(
            "
            4 idle
            2004 #1 held {trig=1} diff c:[trig]
            2306 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// A command lasting two seconds that makes `ops` `after` ms into each of its first four runs.
fn on_each_run(scenario: Scenario, after: u64, ops: &[Op]) -> Scenario {
    (1..=4).fold(scenario, |s, k| {
        ops.iter().fold(s.command(k, Command::lasting(2000)), |s, op| {
            s.at(At::fire(k, after), op.clone())
        })
    })
}

/// A save of `file`: a temporary written and renamed over it.
fn saved(file: &str) -> [Op; 2] {
    let tmp = format!("{file}.tmp");
    [Op::write(tmp.as_str(), 5), Op::rename(tmp.as_str(), file)]
}

/// `f` appended at 1000 under two watches of one mask, and saved by the first watch's command `after`
/// ms into each run.
fn saved_under_two_watches(after: u64) -> Scenario {
    let watches = w(DEFAULT)
        .with(Op::write("w/f", 10))
        .watch(Watch::at("w").named("w2").max_settle(9000))
        .at(1000, Op::append("w/f", 1));
    on_each_run(watches, after, &saved("w/f"))
}

#[test]
fn b02_a_command_saving_its_file_under_two_watches_of_one_mask() {
    saved_under_two_watches(100).run().pins(
        "
        4 w idle
        4 w2 idle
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
fn b02_a_command_saving_its_file_as_it_exits_under_two_watches_of_one_mask() {
    saved_under_two_watches(1999).run().pins(
        "
        4 w idle
        4 w2 idle
        2002 w #1 held {f=11} diff m:[f]
        2002 w2 #1 held {f=11} diff m:[f]
        2304 w2 idle
        4004 w idle
        5005 w2 #2 held {f=5} diff c:[f] d:[f]
        5307 w2 idle
        end w: idle; view = disk; reference = disk
        end w2: idle; view = disk; reference = disk
        ",
    );
}

/// An outer watch at `w` and an inner one at `w/in`: `in/f` appended at 1000, and saved by the outer
/// watch's command 100 ms into each run.
#[test]
fn b02_a_command_saving_a_file_an_inner_watch_holds() {
    let watches = Scenario::new()
        .with(Op::mkdir("w"))
        .with(Op::mkdir("w/in"))
        .with(Op::write("w/in/f", 10))
        .watch(Watch::at("w").events(DEFAULT))
        .watch(Watch::at("w/in").named("in").events(DEFAULT))
        .at(1000, Op::append("w/in/f", 1));
    on_each_run(watches, 100, &saved("w/in/f")).run().pins(
        "
        4 w idle
        6 in idle
        2002 in #1 held {f=11} diff m:[f]
        2304 in idle
        2306 w #1 held {in/{f=11}} diff m:[in/f]
        3410 in #2 held {f=5} diff c:[f] d:[f]
        3712 in idle
        4308 w idle
        end w: idle; view = disk; reference = disk
        end in: idle; view = disk; reference = disk
        ",
    );
}

/// `trig` at 1000 and `late` at 10000; half a second into each run the command replaces the watched
/// directory with one holding `out`.
#[test]
fn b02_a_command_making_its_anchor_again_on_each_run() {
    let triggered = w(DEFAULT)
        .at(1000, Op::write("w/trig", 1))
        .at(10_000, Op::write("w/late", 1))
        .until(15_000);
    on_each_run(triggered, 500, &replacing("w", &["out"])).run().pins(
        "
        4 idle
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
fn b02_a_command_saving_the_file_it_watches() {
    let watched = Scenario::new()
        .with(Op::write("f", 10))
        .watch(Watch::at("f"))
        .at(1000, Op::append("f", 1))
        .at(10_000, Op::append("f", 1))
        .until(15_000);
    on_each_run(watched, 100, &saved("f")).run().pins(
        "
        4 idle
        2002 #1 held file=11 diff m:[.]
        4004 idle
        11002 #2 held file=6 diff m:[.]
        13004 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// `trig` at 1000 under `watch`, `settle` 500 ms and `max_settle` 2 s, the least `max_settle` a
/// config takes over that `settle`: the command never ends, and is stopped at its deadline, four
/// `max_settle` after it starts.
pub(super) fn hung(watch: Watch) -> Scenario {
    on(watch.settle(500).max_settle(2000))
        .with(Op::write("w/a", 1))
        .at(1000, Op::write("w/trig", 1))
        .command(1, Command::default().hung())
        .until(17_000)
}

/// The command never reports; a change that nets to nothing follows. The stop fails the run, so the
/// change runs its input again.
#[test]
fn b06_the_command_never_reports() {
    hung(Watch::at("w"))
        .at(13_000, Op::write("w/tmp", 1))
        .at(13_100, Op::remove("w/tmp"))
        .run()
        .pins(
            "
        4 idle
        1504 #1 held {a=1 trig=1} diff c:[trig]
        9506 idle
        13602 #2 held {a=1 trig=1} diff c:[trig]
        13904 idle
        end: idle; view = disk; reference = disk
        ",
        );
}

/// The watch detached at 3000, while its command hangs: it is reaped as its command, stopped, ends.
#[test]
fn b06_the_command_never_reports_detached_mid_run() {
    hung(Watch::at("w").detached(3000)).run().pins(
        "
        4 idle
        1504 #1 held {a=1 trig=1} diff c:[trig]
        9504 gone
        ",
    );
}

/// `a`, `b` and `c` made at 1000 under a per-file watch, `settle` 500 ms and `max_settle` 2 s; the
/// command never ends on `b`, is stopped at its deadline, and the file behind it runs. `c` appended
/// at 20000: `b`, its run failed, runs again beside it.
#[test]
fn b06_the_command_never_reports_for_one_file_of_three() {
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
            4 idle
            1504 #1 held {a=1 b=1 c=1} per-file[a,b,c]
            10106 idle
            20502 #2 held {a=1 b=1 c=2} per-file[b,c]
            21104 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// A per-file run of `a` and `b`, made at 1000, whose command fails for `a`; `c` made at 6000.
#[test]
fn b07_a_per_file_run_failing_for_one_file() {
    on(Watch::at("w").per_file().events(DEFAULT))
        .at(1000, Op::write("w/a", 1))
        .at(1000, Op::write("w/b", 1))
        .command(1, Command::default().failed_for("a"))
        .at(6000, Op::write("w/c", 1))
        .run()
        .pins(
            "
            4 idle
            2004 #1 held {a=1 b=1} per-file[a,b]
            2606 idle
            7004 #2 held {a=1 b=1 c=1} per-file[a,c]
            7606 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// The same in a directory new to the burst: `d/a` and `d/b` made at 1000, the run failing for `d/a`;
/// `c` made at 6000.
#[test]
fn b07_a_per_file_run_failing_for_one_file_of_a_new_directory() {
    on(Watch::at("w").per_file().events(DEFAULT))
        .at(1000, Op::mkdir("w/d"))
        .at(1000, Op::write("w/d/a", 1))
        .at(1000, Op::write("w/d/b", 1))
        .command(1, Command::default().failed_for("d/a"))
        .at(6000, Op::write("w/c", 1))
        .run()
        .pins(
            "
            4 idle
            2004 #1 held {d/{a=1 b=1}} per-file[d/a,d/b]
            2606 idle
            7004 #2 held {c=1 d/{a=1 b=1}} per-file[d/a,c]
            7606 idle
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
fn b07_a_per_file_run_failing_for_the_file_it_moves_away_under_a_second_watch() {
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
            4 w idle
            4 w2 idle
            2004 w #1 held {a=1 b=1} per-file[a,b]
            2004 w2 #1 held {a=1 b=1} diff c:[a,b]
            2306 w2 idle
            6006 w idle
            9004 w #2 held {b=1 c=1} per-file[c,b]
            9004 w2 #2 held {b=1 c=1} diff c:[c]
            9306 w2 idle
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
fn b07_a_per_file_target_whose_slot_another_watch_reaped() {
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
            4 w idle
            4 w2 idle
            2004 w #1 held {a=1 t=1} per-file[t]
            2004 w2 #1 held {a=1 t=1} diff c:[t]
            2306 w2 idle
            3506 w2 gone
            5006 w idle
            7004 w #2 held {a=2 c=1 t=1} per-file[a,c]
            7606 w idle
            end w: idle; view = disk; reference = disk
            ",
        );
}

/// `f1` … `f5` made at 1000 under `watch`, per file, `settle` 500 ms and `max_settle` 2 s; each
/// file's command lasts two and a half seconds, so the run lasts longer than four `max_settle`.
fn five_long_commands(watch: Watch) -> Scenario {
    (1..=5)
        .fold(on(watch.per_file().settle(500).max_settle(2000)), |s, i| {
            s.at(1000, Op::write(format!("w/f{i}"), 1))
        })
        .command(1, Command::lasting(2500))
        .until(20_000)
}

/// B7: `f6` made at 15000. Every file runs, each command its own deadline from its own start.
#[test]
fn b07_a_per_file_run_longer_than_four_max_settle() {
    five_long_commands(Watch::at("w")).at(15_000, Op::write("w/f6", 1)).run().pins(
        "
        4 idle
        1504 #1 held {f1..f5=1} per-file[f1,f2,f3,f4,f5]
        14006 idle
        15504 #2 held {f1..f6=1} per-file[f6]
        15806 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// The watch detached at 3000, while its first command runs: it runs what it was handed, and is
/// reaped at its run's last completion.
#[test]
fn b07_a_per_file_run_longer_than_four_max_settle_detached_mid_run() {
    five_long_commands(Watch::at("w").detached(3000)).run().pins(
        "
        4 idle
        1504 #1 held {f1..f5=1} per-file[f1,f2,f3,f4,f5]
        14004 gone
        ",
    );
}

/// `trig` at 1000; the command lasts two seconds and writes `out` 100 ms in.
pub(super) fn running_for_two_seconds() -> Scenario {
    w(DEFAULT)
        .at(1000, Op::write("w/trig", 1))
        .command(1, Command::lasting(2000))
        .at(At::fire(1, 100), Op::write("w/out", 1))
}

/// The watcher's queue overflows half a second into the run.
#[test]
fn an_overflow_while_the_command_runs() {
    running_for_two_seconds().overflow(At::fire(1, 500)).run().pins(
        "
        4 idle
        2004 #1 held {trig=1} diff c:[trig]
        4006 idle
        end: idle; view = disk; reference = disk
        ",
    );
}
