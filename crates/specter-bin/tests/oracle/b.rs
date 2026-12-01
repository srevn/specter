//! B: while the command runs.

use super::{DEFAULT, on, replacing, w};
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
        5005 w2 #2 held {f=5} diff c:[f] d:[f]
        5006 w idle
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

/// `trig` at 1000; half a second into each run the command replaces the watched directory with one
/// holding `out`.
#[test]
fn b02_a_command_making_its_anchor_again_on_each_run() {
    let triggered = w(DEFAULT).at(1000, Op::write("w/trig", 1));
    on_each_run(triggered, 500, &replacing("w", &["out"])).run().pins(
        "
        4 idle
        2004 #1 held {trig=1} diff c:[trig]
        2504 pending
        3510 #2 held {out=1} diff -
        4010 pending
        5016 #3 held {out=1} diff -
        5516 pending
        6522 #4 held {out=1} diff -
        7022 pending
        8028 #5 held {out=1} diff -
        8330 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// `trig` at 1000 under a deadline of 2 s: the gate cancels the run at fire + 8000, and the command
/// dies 5 ms after.
pub(super) fn hung() -> Scenario {
    on(Watch::at("w").max_settle(2000))
        .with(Op::write("w/a", 1))
        .at(1000, Op::write("w/trig", 1))
        .command(1, Command::lasting(8005).failed())
        .until(17_000)
}

/// The command never reports; a change that nets to nothing follows.
#[test]
fn b06_the_command_never_reports() {
    hung().at(13_000, Op::write("w/tmp", 1)).at(13_100, Op::remove("w/tmp")).run().pins(
        "
        4 idle
        2004 #1 held {a=1 trig=1} diff c:[trig]
        10006 idle
        14102 #2 held {a=1 trig=1} diff ∅
        14404 idle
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
            2306 idle
            7004 #2 held {a=1 b=1 c=1} per-file[c]
            7306 idle
            end: idle; view = disk; reference = disk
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
        3508 #2 held {out=1 trig=1} diff c:[out,trig]
        3810 idle
        end: idle; view = disk; reference = disk
        ",
    );
}
