//! A: from a first event to the fire.

use super::{DEFAULT, STRUCTURE, creates, on, primed, w};
use specter_bin::testkit::world::{At, Command, Op, Scenario, Watch};
use specter_core::{ClassSet, GlobPattern, SubtreeScan};

/// `newfile.bin` made at 1000 and grown a byte every 200 ms to 6800.
fn created_and_filled(events: ClassSet) -> Scenario {
    w(events).at(1000, Op::write("w/newfile.bin", 1)).every(
        1200,
        6800,
        200,
        &Op::append("w/newfile.bin", 1),
    )
}

/// A1, E1: the control.
#[test]
fn a01_an_append_to_a_covered_file() {
    w(DEFAULT)
        .with(Op::write("w/big.bin", 0))
        .every(1000, 6800, 200, &Op::append("w/big.bin", 1))
        .run()
        .pins(
            "
            4 idle
            7802 #1 held {big.bin=30} diff m:[big.bin]
            8104 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// A1 on a structure-only mask.
#[test]
fn a02_an_append_to_a_covered_file_structure_only() {
    w(STRUCTURE)
        .with(Op::write("w/big.bin", 0))
        .every(1000, 6800, 200, &Op::append("w/big.bin", 1))
        .run()
        .pins(
            "
            4 idle
            end: idle; disk {big.bin=30}; view {big.bin=0}; reference {big.bin=0}
            ",
        );
}

/// A3, E2.
#[test]
fn a03_a_file_created_and_filled_past_settle() {
    created_and_filled(DEFAULT).run().pins(
        "
        4 idle
        7802 #1 held {newfile.bin=30} diff c:[newfile.bin]
        8104 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn a04_a_file_filled_past_a_command_that_outlasts_it() {
    created_and_filled(DEFAULT).command(1, Command::lasting(12_000)).until(20_000).run().pins(
        "
        4 idle
        7802 #1 held {newfile.bin=30} diff c:[newfile.bin]
        19804 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// A5, E3.
#[test]
fn a05_a_directory_created_and_filled_past_settle() {
    creates(w(DEFAULT).at(1000, Op::mkdir("w/d")), "d/f", 1200, 200, 30).run().pins(
        "
        4 idle
        8004 #1 held {d/{f01..f30=1}} diff c:[d,d/f01..d/f30]
        8306 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn a06_a_file_created_and_filled_structure_only() {
    created_and_filled(STRUCTURE).run().pins(
        "
        4 idle
        8016 #1 held {newfile.bin=30} diff c:[newfile.bin]
        8318 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// A6, E13: ten bytes a file, from 1100. `d/` is the view from the look at 1000, so each file made
/// in it is heard and read by a look as it lands: the last's commit, at 6902, reopens the window,
/// and the read a `settle` on concludes.
#[test]
fn a06_a_directory_created_and_filled_structure_only() {
    w(STRUCTURE)
        .at(1000, Op::mkdir("w/d"))
        .each(1100, 200, (0..30).map(|i| Op::write(format!("w/d/f{i:02}"), 10)))
        .until(11_000)
        .run()
        .pins(
            "
            4 idle
            7904 #1 held {d/{f00..f29=10}} diff c:[d,d/f00..d/f29]
            8206 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

#[test]
fn a07_a_temporary_filled_and_renamed_over_its_target() {
    primed(w(DEFAULT).with(Op::write("w/target.txt", 10)))
        .at(3800, Op::write("w/target.txt.tmp", 1))
        .every(4000, 9600, 200, &Op::append("w/target.txt.tmp", 1))
        .at(9800, Op::rename("w/target.txt.tmp", "w/target.txt"))
        .run()
        .pins(
            "
            4 idle
            2004 #1 held {prime.txt=1 target.txt=10} diff c:[prime.txt]
            2306 idle
            10802 #2 held {prime.txt=1 target.txt=30} diff c:[target.txt] d:[target.txt]
            11104 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// `.target.tmp`, outside the scope, grown a byte every 200 ms from `from` and renamed over
/// `target.txt` with its last byte.
fn hidden_temporary(scenario: Scenario, from: impl Fn(u64) -> At) -> Scenario {
    (0..30)
        .fold(scenario.with(Op::write("w/target.txt", 10)), |s, i| {
            s.at(from(200 * i), Op::append("w/.target.tmp", 1))
        })
        .at(from(200 * 29), Op::rename("w/.target.tmp", "w/target.txt"))
}

/// A Sub that never fired.
#[test]
fn a08_an_entry_outside_the_scope_a_sub_never_fired() {
    hidden_temporary(w(DEFAULT), |after| At::Origin(1000 + after)).run().pins(
        "
        4 idle
        2002 idle
        7804 #1 held {target.txt=30} diff c:[target.txt] d:[target.txt]
        8106 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// A Sub that never fired; the entry is excluded by name.
#[test]
fn a08_an_excluded_entry_a_sub_never_fired() {
    let scan =
        SubtreeScan::builder().exclude(GlobPattern::compile("*.part").expect("a glob")).build();
    on(Watch::at("w").scan(scan))
        .with(Op::write("w/target.txt", 10))
        .every(1000, 6800, 200, &Op::append("w/dl.part", 1))
        .run()
        .pins(
            "
            4 idle
            2002 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// The Sub's last run failed.
#[test]
fn a08_an_entry_outside_the_scope_the_last_run_failed() {
    hidden_temporary(primed(w(DEFAULT)), |after| At::exit(1, 1500 + after))
        .command(1, Command::default().failed())
        .run()
        .pins(
            "
            4 idle
            2004 #1 held {prime.txt=1 target.txt=10} diff c:[prime.txt]
            2306 idle
            4806 #2 held {.target.tmp=6 prime.txt=1 target.txt=10} view {prime.txt=1 \
            target.txt=10} diff c:[prime.txt]
            5108 idle
            10608 #3 held {prime.txt=1 target.txt=30} diff c:[target.txt] d:[target.txt]
            10910 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

fn deleted(events: ClassSet) -> Scenario {
    w(events).with(Op::write("w/victim.txt", 1)).at(1000, Op::remove("w/victim.txt"))
}

#[test]
fn a09_a_delete() {
    deleted(DEFAULT).run().pins(
        "
        4 idle
        2002 #1 held {} diff d:[victim.txt]
        2304 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn a09_a_delete_structure_only() {
    deleted(STRUCTURE).run().pins(
        "
        4 idle
        2002 #1 held {} diff d:[victim.txt]
        2304 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// The settle's walk is emitted at 2000 and read at 2001, after the second append.
#[test]
fn a10_an_append_inside_the_verifying_walk() {
    w(DEFAULT)
        .with(Op::write("w/big.bin", 0))
        .at(1000, Op::append("w/big.bin", 1))
        .at(2001, Op::append("w/big.bin", 1))
        .run()
        .pins(
            "
            4 idle
            3003 #1 held {big.bin=2} diff m:[big.bin]
            3305 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// `b` lands at 2001, a millisecond before the window's close: its event rests the burst for a look
/// at once, whose answer shows `b` for the first time, and the read a `settle` after it concludes.
#[test]
fn a10_a_create_just_before_the_close_structure_only() {
    w(STRUCTURE).at(1000, Op::write("w/a", 1)).at(2001, Op::write("w/b", 1)).run().pins(
        "
        4 idle
        3005 #1 held {a=1 b=1} diff c:[a,b]
        3307 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// A11, E12.
#[test]
fn a11_a_single_create_structure_only() {
    w(STRUCTURE).at(1000, Op::write("w/x", 1)).run().pins(
        "
        4 idle
        2004 #1 held {x=1} diff c:[x]
        2306 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn a12_a_writer_past_max_settle() {
    on(Watch::at("w").max_settle(4000))
        .with(Op::write("w/big.bin", 0))
        .at(1000, Op::write("w/trigger.txt", 1))
        .every(1000, 7800, 200, &Op::append("w/big.bin", 1))
        .run()
        .pins(
            "
            4 idle
            5002 #1 forced held {big.bin=21 trigger.txt=1} diff c:[trigger.txt] m:[big.bin]
            5304 idle
            8802 #2 held {big.bin=35 trigger.txt=1} diff m:[big.bin]
            9104 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

#[test]
fn a13_a_writer_past_max_settle_structure_only() {
    on(Watch::at("w").events(STRUCTURE).max_settle(4000))
        .with(Op::write("w/big.bin", 0))
        .at(1000, Op::write("w/trigger.txt", 1))
        .every(1000, 7800, 200, &Op::append("w/big.bin", 1))
        .run()
        .pins(
            "
            4 idle
            5002 #1 forced held {big.bin=21 trigger.txt=1} diff c:[trigger.txt] m:[big.bin]
            9306 #2 forced held {big.bin=35 trigger.txt=1} diff m:[big.bin]
            10610 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// A13's writer goes on to 15 000, past three `max_settle`s.
#[test]
fn a13_a_writer_past_max_settle_three_times_structure_only() {
    on(Watch::at("w").events(STRUCTURE).max_settle(4000))
        .with(Op::write("w/big.bin", 0))
        .at(1000, Op::write("w/trigger.txt", 1))
        .every(1000, 15_000, 200, &Op::append("w/big.bin", 1))
        .until(22_000)
        .run()
        .pins(
            "
            4 idle
            5002 #1 forced held {big.bin=21 trigger.txt=1} diff c:[trigger.txt] m:[big.bin]
            9306 #2 forced held {big.bin=42 trigger.txt=1} diff m:[big.bin]
            13610 #3 forced held {big.bin=64 trigger.txt=1} diff m:[big.bin]
            16918 #4 held {big.bin=71 trigger.txt=1} diff m:[big.bin]
            17220 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// `log.txt` appended to 3999: the settle's walk is emitted at 4999, and the deadline (5000) falls
/// while it is read.
fn deadline() -> Scenario {
    on(Watch::at("w").max_settle(4000))
        .with(Op::write("w/log.txt", 1))
        .each(1000, 500, (0..6).map(|_| Op::append("w/log.txt", 1)))
        .at(3999, Op::append("w/log.txt", 1))
}

/// A14, A15: the walk the deadline falls inside is the burst's last, and met its window closed.
#[test]
fn a14_the_deadline_inside_a_walk() {
    deadline().run().pins(
        "
        4 idle
        5001 #1 held {log.txt=8} diff m:[log.txt]
        5303 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// A14: no append cancels a walk, so each burst's deadline bounds it, and the run after the last
/// append is unforced.
#[test]
fn a14_the_deadline_inside_a_walk_then_an_append_every_400_ms() {
    deadline().every(5001, 11_801, 400, &Op::append("w/log.txt", 1)).run().pins(
        "
        4 idle
        5001 #1 forced held {log.txt=9} view {log.txt=8} diff m:[log.txt]
        9305 #2 forced held {log.txt=19} diff m:[log.txt]
        9607 idle
        12803 #3 held {log.txt=26} diff m:[log.txt]
        13105 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn a15_an_agreeing_answer_at_the_deadline_structure_only() {
    w(STRUCTURE)
        .with(Op::write("w/big.bin", 0))
        .at(1000, Op::write("w/trigger.txt", 1))
        .every(1500, 7300, 200, &Op::append("w/big.bin", 1))
        .run()
        .pins(
            "
            4 idle
            9002 #1 forced held {big.bin=30 trigger.txt=1} diff c:[trigger.txt] m:[big.bin]
            10306 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// A per-file watch under its default mask.
#[test]
fn a16_a_file_created_under_a_per_file_watch() {
    on(Watch::at("w").per_file())
        .with(Op::write("w/old.txt", 1))
        .at(1000, Op::write("w/new.bin", 1))
        .every(1200, 3800, 200, &Op::append("w/new.bin", 1))
        .at(6000, Op::append("w/old.txt", 1))
        .until(10_000)
        .run()
        .pins(
            "
            4 idle
            4802 #1 held {new.bin=15 old.txt=1} per-file[new.bin]
            5104 idle
            7002 #2 held {new.bin=15 old.txt=2} per-file[old.txt]
            7304 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// `f` made at 1000, the watcher's queue overflowing at 1500 inside the window and losing nothing,
/// and `f` appended at 1800.
#[test]
fn an_overflow_inside_the_window_then_an_append() {
    w(DEFAULT)
        .at(1000, Op::write("w/f", 1))
        .overflow(1500)
        .at(1800, Op::append("w/f", 1))
        .run()
        .pins(
            "
            4 idle
            2802 #1 held {f=2} diff c:[f]
            3104 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// `f` made at 1000; at 2004, after the closing read sent at 2002 has read and before its answer,
/// `g` made and its note lost to an overflow.
#[test]
fn an_overflow_losing_a_change_made_after_the_closing_read_read() {
    w(DEFAULT)
        .at(1000, Op::write("w/f", 1))
        .at(2004, Op::write("w/g", 1))
        .overflow(2004)
        .run()
        .pins(
            "
            4 idle
            3008 #1 held {f=1 g=1} diff c:[f,g]
            3310 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// `d1/f` appended at 1000; at 1500 `d2/g`, which the burst was not told of, appended in place and
/// its note lost to an overflow.
#[test]
fn an_overflow_losing_an_append_off_the_bursts_chains() {
    w(DEFAULT)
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
            2806 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// `f` made at 1000 and appended at 1500; at 2502, after the closing read sent at 2500 has read and
/// before its answer, an overflow that loses nothing.
#[test]
fn an_overflow_after_the_closing_read_read_losing_nothing() {
    w(DEFAULT)
        .at(1000, Op::write("w/f", 1))
        .at(1500, Op::append("w/f", 1))
        .overflow(2502)
        .run()
        .pins(
            "
            4 idle
            2504 #1 held {f=2} diff c:[f]
            2806 idle
            end: idle; view = disk; reference = disk
            ",
        );
}
