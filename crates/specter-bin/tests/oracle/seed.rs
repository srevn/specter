//! A watch's first read.

use super::{DEFAULT, per_file};
use specter_bin::testkit::world::{Op, Scenario, Watch};

/// `b.txt` made at 1, as the cold Seed's walk reads: the walk is kept and its answer, `b.txt` in
/// it, is the baseline; the event opened the window, and the read a `settle` after it concludes on
/// the baseline. The files made after the first read run.
#[test]
fn an_event_inside_a_per_file_watchs_first_read() {
    per_file()
        .at(1, Op::write("w/b.txt", 1))
        .at(3000, Op::write("w/c1", 1))
        .at(6000, Op::write("w/c2", 1))
        .until(10_000)
        .run()
        .pins(
            "
            1003 idle
            4004 #1 held {a.txt=1 b.txt=1 c1=1} per-file[c1]
            4306 idle
            7004 #2 held {a.txt=1 b.txt=1 c1=1 c2=1} per-file[c2]
            7306 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// `an_event_inside_a_per_file_watchs_first_read`'s control: nothing inside the first read.
#[test]
fn arrivals_after_a_per_file_watchs_first_read() {
    per_file()
        .at(3000, Op::write("w/c1", 1))
        .at(6000, Op::write("w/c2", 1))
        .until(10_000)
        .run()
        .pins(
            "
            2 idle
            4004 #1 held {a.txt=1 c1=1} per-file[c1]
            4306 idle
            7004 #2 held {a.txt=1 c1=1 c2=1} per-file[c2]
            7306 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// Two watches, `w` and `w/in`, the inner attached at 1000: `in/x` made at 1001, as the inner's cold
/// Seed reads. The inner's first read is its baseline and runs nothing; the outer, at rest over a
/// tree without `x`, runs alone.
#[test]
fn an_inner_watchs_first_read_under_an_outer() {
    Scenario::new()
        .with(Op::mkdir("w"))
        .with(Op::mkdir("w/in"))
        .with(Op::write("w/in/b", 1))
        .watch(Watch::at("w").events(DEFAULT))
        .watch(Watch::at("w/in").named("in").events(DEFAULT).attached(1000))
        .at(1001, Op::write("w/in/x", 1))
        .until(6000)
        .run()
        .pins(
            "
            2 w idle
            2003 in idle
            2005 w #1 held {in/{b=1 x=1}} diff c:[in/x]
            2305 w idle
            end w: idle; view = disk; reference = disk
            end in: idle; view = disk; reference = disk
            ",
        );
}
