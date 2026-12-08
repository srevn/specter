//! A note the watcher's queue lost.

use super::{DEFAULT, on, primed, running_for_two_seconds, watch};
use specter_bin::testkit::world::{At, Command, Op, Scenario, Watch};

/// `f` made at 1000, the watcher's queue overflowing at 1500 inside the window and losing nothing,
/// and `f` appended at 1800.
#[test]
fn an_overflow_inside_the_window_then_an_append() {
    watch(DEFAULT)
        .at(1000, Op::write("w/f", 1))
        .overflow(1500)
        .at(1800, Op::append("w/f", 1))
        .run()
        .pins(
            "
            4 idle
            2802 #1 held {f=2} diff c:[f]
            3102 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// `f` made at 1000; at 2004, after the closing read sent at 2002 has read and before its answer,
/// `g` made and its note lost to an overflow.
#[test]
fn an_overflow_losing_a_change_made_after_the_closing_read_read() {
    watch(DEFAULT)
        .at(1000, Op::write("w/f", 1))
        .at(2004, Op::write("w/g", 1))
        .overflow(2004)
        .run()
        .pins(
            "
            4 idle
            3008 #1 held {f=1 g=1} diff c:[f,g]
            3308 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// `d1/f` appended at 1000; at 1500 `d2/g`, which the burst was not told of, appended in place and
/// its note lost to an overflow.
#[test]
fn an_overflow_losing_an_append_off_the_bursts_chains() {
    watch(DEFAULT)
        .with(Op::mkdir("w/d1"))
        .with(Op::write("w/d1/f", 1))
        .with(Op::mkdir("w/d2"))
        .with(Op::write("w/d2/g", 1))
        .at(1000, Op::append("w/d1/f", 1))
        .at(1500, Op::append("w/d2/g", 1))
        .overflow(1500)
        .run()
        .pins(
            "
            4 idle
            2504 #1 held {d1/{f=2} d2/{g=2}} diff m:[d1/f,d2/g]
            2804 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// `f` made at 1000 and appended at 1500; at 2502, after the closing read sent at 2500 has read and
/// before its answer, an overflow that loses nothing.
#[test]
fn an_overflow_after_the_closing_read_read_losing_nothing() {
    watch(DEFAULT)
        .at(1000, Op::write("w/f", 1))
        .at(1500, Op::append("w/f", 1))
        .overflow(2502)
        .run()
        .pins(
            "
            4 idle
            2504 #1 held {f=2} diff c:[f]
            2804 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// The command writes `out` 100 ms in; the watcher's queue overflows half a second into the run.
#[test]
fn an_overflow_while_the_command_runs() {
    running_for_two_seconds(watch(DEFAULT))
        .at(At::fire(1, 100), Op::write("w/out", 1))
        .overflow(At::fire(1, 500))
        .run()
        .pins(
            "
            4 idle
            2004 #1 held {trig=1} diff c:[trig]
            4006 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// Half a second into the run the command makes `sub/new`, its note lost to an overflow.
#[test]
fn an_overflow_losing_a_create_in_a_subdirectory_while_the_command_runs() {
    running_for_two_seconds(watch(DEFAULT).with(Op::mkdir("w/sub")).with(Op::write("w/sub/a", 1)))
        .at(At::fire(1, 500), Op::write("w/sub/new", 1))
        .overflow(At::fire(1, 500))
        .run()
        .pins(
            "
            4 idle
            2004 #1 held {sub/{a=1} trig=1} diff c:[trig]
            4006 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// `w` holds `d/` alone, and `d/trig` made at 1000 runs it; half a second into the run the command
/// makes `new` beside `d`, its note lost to an overflow: of every watched entry, only `w` itself
/// lists `new`.
#[test]
fn an_overflow_losing_a_create_at_the_top_level_while_the_command_runs() {
    watch(DEFAULT)
        .with(Op::mkdir("w/d"))
        .with(Op::write("w/d/a", 1))
        .at(1000, Op::write("w/d/trig", 1))
        .command(1, Command::lasting(2000))
        .at(At::fire(1, 500), Op::write("w/new", 1))
        .overflow(At::fire(1, 500))
        .run()
        .pins(
            "
            4 idle
            2004 #1 held {d/{a=1 trig=1}} diff c:[d/trig]
            4006 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// The command writes `out` 100 ms in; the watcher's queue overflows a millisecond after the exit,
/// inside the exit's read.
#[test]
fn an_overflow_inside_the_exits_read() {
    running_for_two_seconds(watch(DEFAULT))
        .at(At::fire(1, 100), Op::write("w/out", 1))
        .overflow(At::exit(1, 1))
        .run()
        .pins(
            "
            4 idle
            2004 #1 held {trig=1} diff c:[trig]
            5008 #2 held {out=1 trig=1} diff c:[out]
            5308 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// `x` made at 1000 under a watch that has never run, and its note lost to an overflow.
#[test]
fn an_overflow_losing_a_change_on_a_watch_that_never_ran() {
    watch(DEFAULT).at(1000, Op::write("w/x", 1)).overflow(1000).run().pins(
        "
        4 idle
        2004 #1 held {x=1} diff c:[x]
        2304 idle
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
            2304 idle
            6004 #2 held {prime.txt=1 x=1} per-file[x]
            6304 idle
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
            2304 in idle
            2307 w #1 held {in/{trig=1}} diff c:[in/trig]
            2607 w idle
            6004 in #2 held {trig=1 x=1} diff c:[x]
            6304 in idle
            6307 w #2 held {in/{trig=1 x=1}} diff c:[in/x]
            6607 w idle
            end w: idle; view = disk; reference = disk
            end in: idle; view = disk; reference = disk
            ",
        );
}
