//! A glob's matches.

use super::{STRUCTURE, creates};
use specter_bin::testkit::world::{At, Command, Op, Scenario, Watch};

/// A glob's first match, from its appearance to its first command.
#[test]
fn a_globs_first_match() {
    Scenario::new()
        .with(Op::mkdir("w"))
        .watch(Watch::pattern("w/*"))
        .at(1000, Op::mkdir("w/m"))
        .run()
        .pins(
            "
            2 w/* idle
            1154 w/* idle
            2156 w/*@w/m #1 held {} diff ∅
            2456 w/*@w/m idle
            end w/*: idle; view = disk; reference = disk
            end w/*@w/m: idle; view = disk; reference = disk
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
fn a_per_file_globs_match_appearing_after_its_first_pass() {
    a_match_appearing(Watch::pattern("w/*").per_file()).run().pins(
        "
        2 w/* idle
        1154 w/* idle
        2156 w/*@w/m idle
        4004 w/*@w/m #1 held {a=1} per-file[a]
        4304 w/*@w/m idle
        7004 w/*@w/m #2 held {a=1 b=1} per-file[b]
        7304 w/*@w/m idle
        end w/*: idle; view = disk; reference = disk
        end w/*@w/m: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn a_per_file_globs_match_appearing_after_its_first_pass_structure_only() {
    a_match_appearing(Watch::pattern("w/*").per_file().events(STRUCTURE)).run().pins(
        "
        2 w/* idle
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

/// A watch waiting at `w/m`, settling in 100 ms, and a pattern `w/*` over its directory: `m` made
/// at 1000 runs the watch, its command over in 10 ms, and the pattern's pass then attaches a watch
/// of its own at `m`, which runs for the match's appearance; `m/a` made at 3000 runs each.
#[test]
fn a_match_made_where_a_watch_already_stands() {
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
            0 m pending
            2 w/* idle
            1102 m #1 held {} diff ∅
            1112 m idle
            1154 w/* idle
            2156 w/*@w/m #1 held {} diff ∅
            2456 w/*@w/m idle
            3104 m #2 held {a=1} diff c:[a]
            3404 m idle
            4004 w/*@w/m #2 held {a=1} diff c:[a]
            4304 w/*@w/m idle
            end m: idle; view = disk; reference = disk
            end w/*: idle; view = disk; reference = disk
            end w/*@w/m: idle; view = disk; reference = disk
            ",
        );
}

/// `w/*` over `w/m`: `m/trig` made at 1000; `w/*` detached at 2100, while its match's four-second
/// command runs, and attached again at 2200, whose pass attaches the match a watch that reads its
/// own tree. The command makes `m/out` a second in, a change to the new match's watch, which waits
/// for the old command: the old match's watch is gone at its run's end, and the new one runs then.
#[test]
fn a_glob_detached_mid_run_and_attached_again_before_its_command_writes() {
    Scenario::new()
        .with(Op::mkdir("w"))
        .with(Op::mkdir("w/m"))
        .watch(Watch::pattern("w/*").detached(2100))
        .watch(Watch::pattern("w/*").attached(2200))
        .at(1000, Op::write("w/m/trig", 1))
        .command_of("w/*@w/m", 1, Command::lasting(4000))
        .at(At::fire_of("w/*@w/m", 1, 1000), Op::write("w/m/out", 1))
        .run()
        .pins(
            "
            2 w/* idle
            4 w/*@w/m idle
            2004 w/*@w/m #1 held {trig=1} diff c:[trig]
            2100 w/* gone
            2202 w/* idle
            2204 w/*@w/m idle
            6004 w/*@w/m gone
            6007 w/*@w/m #2 held {out=1 trig=1} diff c:[out]
            6307 w/*@w/m idle
            end w/*: idle; view = disk; reference = disk
            end w/*@w/m: idle; view = disk; reference = disk
            ",
        );
}

/// A glob over `*.log`: `app.log`, matched, grows every 100 ms while files the glob does not match
/// arrive every 300 ms, each a pass of the chain.
#[test]
fn a_matched_log_appended_at_every_pass() {
    creates(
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
        2 w/*.log idle
        4 w/*.log@w/app.log idle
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
        5302 w/*.log@w/app.log idle
        end w/*.log: idle; disk {app.log=32}; view {app.log=30}; reference {app.log=30}
        end w/*.log@w/app.log: idle; view = disk; reference = disk
        ",
    );
}

/// A per-file glob over `*.log`: `a.log` made at 1000, matched, and appended at 5000.
#[test]
fn a_matched_log_made_and_appended_under_a_per_file_glob() {
    Scenario::new()
        .with(Op::mkdir("w"))
        .watch(Watch::pattern("w/*.log").per_file())
        .at(1000, Op::write("w/a.log", 1))
        .at(5000, Op::append("w/a.log", 1))
        .run()
        .pins(
            "
            2 w/*.log idle
            1154 w/*.log idle
            2158 w/*.log@w/a.log #1 held file=1 per-file[.]
            2458 w/*.log@w/a.log idle
            6002 w/*.log@w/a.log #2 held file=2 per-file[.]
            6302 w/*.log@w/a.log idle
            end w/*.log: idle; disk {a.log=2}; view {a.log=1}; reference {a.log=1}
            end w/*.log@w/a.log: idle; view = disk; reference = disk
            ",
        );
}
