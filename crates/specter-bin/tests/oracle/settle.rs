//! From a first event to the fire.

use super::{DEFAULT, STRUCTURE, creates, on, primed, watch};
use specter_bin::testkit::world::{At, Command, Op, Scenario, Watch};
use specter_core::{ClassSet, GlobPattern, SubtreeScan};

/// `newfile.bin` made at 1000 and grown a byte every 200 ms to 6800.
fn created_and_filled(events: ClassSet) -> Scenario {
    watch(events).at(1000, Op::write("w/newfile.bin", 1)).every(
        1200,
        6800,
        200,
        &Op::append("w/newfile.bin", 1),
    )
}

/// The control.
#[test]
fn an_append_to_a_covered_file() {
    watch(DEFAULT)
        .with(Op::write("w/big.bin", 0))
        .every(1000, 6800, 200, &Op::append("w/big.bin", 1))
        .run()
        .pins(
            "
            2 idle
            7802 #1 held {big.bin=30} diff m:[big.bin]
            8102 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

#[test]
fn an_append_to_a_covered_file_structure_only() {
    watch(STRUCTURE)
        .with(Op::write("w/big.bin", 0))
        .every(1000, 6800, 200, &Op::append("w/big.bin", 1))
        .run()
        .pins(
            "
            2 idle
            end: idle; disk {big.bin=30}; view {big.bin=0}; reference {big.bin=0}
            ",
        );
}

#[test]
fn a_file_created_and_filled_past_settle() {
    created_and_filled(DEFAULT).run().pins(
        "
        2 idle
        7802 #1 held {newfile.bin=30} diff c:[newfile.bin]
        8102 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn a_file_filled_past_a_command_that_outlasts_it() {
    created_and_filled(DEFAULT).command(1, Command::lasting(12_000)).until(20_000).run().pins(
        "
        2 idle
        7802 #1 held {newfile.bin=30} diff c:[newfile.bin]
        19802 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn a_directory_created_and_filled_past_settle() {
    creates(watch(DEFAULT).at(1000, Op::mkdir("w/d")), "d/f", 1200, 200, 30).run().pins(
        "
        2 idle
        8004 #1 held {d/{f01..f30=1}} diff c:[d,d/f01..d/f30]
        8304 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn a_file_created_and_filled_structure_only() {
    created_and_filled(STRUCTURE).run().pins(
        "
        2 idle
        8016 #1 held {newfile.bin=30} diff c:[newfile.bin]
        8318 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// Ten bytes a file, from 1100. `d/` is the view from the look at 1000, so each file made in it is
/// heard and read by a look as it lands: the last's commit, at 6902, reopens the window, and the
/// read a `settle` on concludes.
#[test]
fn a_directory_created_and_filled_structure_only() {
    watch(STRUCTURE)
        .at(1000, Op::mkdir("w/d"))
        .each(1100, 200, (0..30).map(|i| Op::write(format!("w/d/f{i:02}"), 10)))
        .until(11_000)
        .run()
        .pins(
            "
            2 idle
            7904 #1 held {d/{f00..f29=10}} diff c:[d,d/f00..d/f29]
            8206 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// `d/f` made with `d` at 1000, a byte, and filled a byte every 400 ms to 3400. The look at 1000 is
/// `d`'s first read, after which no burst owes it, and `f` holds no watch on this mask: the closing
/// read of the whole tree is all that reads it again, so the run waits for `f` to stop.
#[test]
fn a_file_filled_in_a_directory_first_seen_structure_only() {
    watch(STRUCTURE)
        .at(1000, Op::mkdir("w/d"))
        .at(1000, Op::write("w/d/f", 1))
        .every(1400, 3400, 400, &Op::append("w/d/f", 1))
        .run()
        .pins(
            "
            2 idle
            5010 #1 held {d/{f=7}} diff c:[d,d/f]
            5312 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

#[test]
fn a_temporary_filled_and_renamed_over_its_target() {
    primed(watch(DEFAULT).with(Op::write("w/target.txt", 10)))
        .at(3800, Op::write("w/target.txt.tmp", 1))
        .every(4000, 9600, 200, &Op::append("w/target.txt.tmp", 1))
        .at(9800, Op::rename("w/target.txt.tmp", "w/target.txt"))
        .run()
        .pins(
            "
            2 idle
            2004 #1 held {prime.txt=1 target.txt=10} diff c:[prime.txt]
            2304 idle
            10802 #2 held {prime.txt=1 target.txt=30} diff c:[target.txt] d:[target.txt]
            11102 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// `.target.tmp`, outside the scope, grown a byte every 200 ms from `from` and renamed over
/// `target.txt` with its last byte.
fn hidden_temporary(scenario: Scenario, from: impl Fn(u64) -> At) -> Scenario {
    (0..30)
        .fold(scenario.with(Op::write("w/target.txt", 10)), |built, index| {
            built.at(from(200 * index), Op::append("w/.target.tmp", 1))
        })
        .at(from(200 * 29), Op::rename("w/.target.tmp", "w/target.txt"))
}

/// A watch that never fired.
#[test]
fn an_entry_outside_the_scope_a_watch_never_fired() {
    hidden_temporary(watch(DEFAULT), |after| At::Origin(1000 + after)).run().pins(
        "
        2 idle
        2002 idle
        7804 #1 held {target.txt=30} diff c:[target.txt] d:[target.txt]
        8104 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// A watch that never fired; the entry is excluded by name.
#[test]
fn an_excluded_entry_a_watch_never_fired() {
    let scan =
        SubtreeScan::builder().exclude(GlobPattern::compile("*.part").expect("a glob")).build();
    on(Watch::at("w").scan(scan))
        .with(Op::write("w/target.txt", 10))
        .every(1000, 6800, 200, &Op::append("w/dl.part", 1))
        .run()
        .pins(
            "
            2 idle
            2002 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// The watch's last run failed.
#[test]
fn an_entry_outside_the_scope_the_last_run_failed() {
    hidden_temporary(primed(watch(DEFAULT)), |after| At::exit(1, 1500 + after))
        .command(1, Command::default().failed())
        .run()
        .pins(
            "
            2 idle
            2004 #1 held {prime.txt=1 target.txt=10} diff c:[prime.txt]
            2304 idle
            4806 #2 held {.target.tmp=6 prime.txt=1 target.txt=10} \
            view {prime.txt=1 target.txt=10} diff c:[prime.txt]
            5106 idle
            10608 #3 held {prime.txt=1 target.txt=30} diff c:[target.txt] d:[target.txt]
            10908 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

fn deleted(events: ClassSet) -> Scenario {
    watch(events).with(Op::write("w/victim.txt", 1)).at(1000, Op::remove("w/victim.txt"))
}

#[test]
fn a_delete() {
    deleted(DEFAULT).run().pins(
        "
        2 idle
        2002 #1 held {} diff d:[victim.txt]
        2302 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn a_delete_structure_only() {
    deleted(STRUCTURE).run().pins(
        "
        2 idle
        2002 #1 held {} diff d:[victim.txt]
        2304 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// The settle's walk is emitted at 2000 and read at 2001, after the second append.
#[test]
fn an_append_inside_the_verifying_walk() {
    watch(DEFAULT)
        .with(Op::write("w/big.bin", 0))
        .at(1000, Op::append("w/big.bin", 1))
        .at(2001, Op::append("w/big.bin", 1))
        .run()
        .pins(
            "
            2 idle
            3003 #1 held {big.bin=2} diff m:[big.bin]
            3303 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// `b` lands at 2001, a millisecond before the window's close: its event rests the burst for a look
/// at once, whose answer shows `b` for the first time, and the read a `settle` after it concludes.
#[test]
fn a_create_just_before_the_close_structure_only() {
    watch(STRUCTURE).at(1000, Op::write("w/a", 1)).at(2001, Op::write("w/b", 1)).run().pins(
        "
        2 idle
        3005 #1 held {a=1 b=1} diff c:[a,b]
        3307 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn a_single_create_structure_only() {
    watch(STRUCTURE).at(1000, Op::write("w/x", 1)).run().pins(
        "
        2 idle
        2004 #1 held {x=1} diff c:[x]
        2306 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn a_writer_past_max_settle() {
    on(Watch::at("w").max_settle(4000))
        .with(Op::write("w/big.bin", 0))
        .at(1000, Op::write("w/trigger.txt", 1))
        .every(1000, 7800, 200, &Op::append("w/big.bin", 1))
        .run()
        .pins(
            "
            2 idle
            5002 #1 forced held {big.bin=21 trigger.txt=1} diff c:[trigger.txt] m:[big.bin]
            5304 idle
            8802 #2 held {big.bin=35 trigger.txt=1} diff m:[big.bin]
            9102 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

#[test]
fn a_writer_past_max_settle_structure_only() {
    on(Watch::at("w").events(STRUCTURE).max_settle(4000))
        .with(Op::write("w/big.bin", 0))
        .at(1000, Op::write("w/trigger.txt", 1))
        .every(1000, 7800, 200, &Op::append("w/big.bin", 1))
        .run()
        .pins(
            "
            2 idle
            5002 #1 forced held {big.bin=21 trigger.txt=1} diff c:[trigger.txt] m:[big.bin]
            9306 #2 forced held {big.bin=35 trigger.txt=1} diff m:[big.bin]
            10610 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// `a_writer_past_max_settle_structure_only`'s writer goes on to 15 000, past three `max_settle`s.
#[test]
fn a_writer_past_max_settle_three_times_structure_only() {
    on(Watch::at("w").events(STRUCTURE).max_settle(4000))
        .with(Op::write("w/big.bin", 0))
        .at(1000, Op::write("w/trigger.txt", 1))
        .every(1000, 15_000, 200, &Op::append("w/big.bin", 1))
        .until(22_000)
        .run()
        .pins(
            "
            2 idle
            5002 #1 forced held {big.bin=21 trigger.txt=1} diff c:[trigger.txt] m:[big.bin]
            9306 #2 forced held {big.bin=42 trigger.txt=1} diff m:[big.bin]
            13610 #3 forced held {big.bin=64 trigger.txt=1} diff m:[big.bin]
            16918 #4 held {big.bin=71 trigger.txt=1} diff m:[big.bin]
            17220 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// `log.txt` appended to `last`: the settle's walk is emitted a second after it and answered two
/// milliseconds on, and the deadline falls at 5000.
fn deadline(last: u64) -> Scenario {
    on(Watch::at("w").max_settle(4000))
        .with(Op::write("w/log.txt", 1))
        .each(1000, 500, (0..6).map(|_| Op::append("w/log.txt", 1)))
        .at(last, Op::append("w/log.txt", 1))
}

/// The walk the deadline falls inside is the burst's last, and met its window closed.
#[test]
fn the_deadline_inside_a_walk() {
    deadline(3999).run().pins(
        "
        2 idle
        5001 #1 held {log.txt=8} diff m:[log.txt]
        5301 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// No append cancels a walk, so each burst's deadline bounds it, and the run after the last append
/// is unforced.
#[test]
fn the_deadline_inside_a_walk_then_an_append_every_400_ms() {
    deadline(3999).every(5001, 11_801, 400, &Op::append("w/log.txt", 1)).run().pins(
        "
        2 idle
        5001 #1 forced held {log.txt=9} view {log.txt=8} diff m:[log.txt]
        9303 #2 forced held {log.txt=19} diff m:[log.txt]
        9605 idle
        12803 #3 held {log.txt=26} diff m:[log.txt]
        13103 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// A walk answered at the deadline is stepped before what is due: emitted at 4998 and answered at
/// 5000, it meets the deadline armed and the window an append at 4999 opened, so the burst rests,
/// and the deadline's closing read, sent at 5000, is its last.
#[test]
fn a_walk_answered_at_the_deadline_is_stepped_before_it() {
    deadline(3998).at(4999, Op::append("w/log.txt", 1)).run().pins(
        "
        2 idle
        5002 #1 forced held {log.txt=9} diff m:[log.txt]
        5302 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn an_agreeing_answer_at_the_deadline_structure_only() {
    watch(STRUCTURE)
        .with(Op::write("w/big.bin", 0))
        .at(1000, Op::write("w/trigger.txt", 1))
        .every(1500, 7300, 200, &Op::append("w/big.bin", 1))
        .run()
        .pins(
            "
            2 idle
            9002 #1 forced held {big.bin=30 trigger.txt=1} diff c:[trigger.txt] m:[big.bin]
            10306 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// `d/` is unreadable from 1500 to 6000, past the deadline at 5000, so the burst's closing reads
/// are denied and it abandons at 5002. The look at `nd/`'s arrival read before `d/` closed: `nd/`
/// is in the view and watched, so its write at 7000 runs, with what the abandoned burst named.
#[test]
fn a_forced_walk_the_walker_is_denied_structure_only() {
    on(Watch::at("w").events(STRUCTURE).max_settle(4000))
        .with(Op::mkdir("w/d"))
        .with(Op::write("w/d/f", 1))
        .at(1000, Op::mkdir("w/nd"))
        .at(1500, Op::chmod("w/d", 0o000))
        .at(6000, Op::chmod("w/d", 0o755))
        .at(7000, Op::write("w/nd/inner.txt", 1))
        .until(12_000)
        .run()
        .pins(
            "
            2 idle
            5002 idle
            8004 #1 held {d/{f=1} nd/{inner.txt=1}} diff c:[nd,nd/inner.txt]
            8306 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// A per-file watch under its default mask.
#[test]
fn a_file_created_under_a_per_file_watch() {
    on(Watch::at("w").per_file())
        .with(Op::write("w/old.txt", 1))
        .at(1000, Op::write("w/new.bin", 1))
        .every(1200, 3800, 200, &Op::append("w/new.bin", 1))
        .at(6000, Op::append("w/old.txt", 1))
        .until(10_000)
        .run()
        .pins(
            "
            2 idle
            4802 #1 held {new.bin=15 old.txt=1} per-file[new.bin]
            5102 idle
            7002 #2 held {new.bin=15 old.txt=2} per-file[old.txt]
            7302 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// A per-file watch over `m`, `old` and `d/`: `z`, `d/b` and `d.txt` made at 1000, `m` appended and
/// `old` renamed to `a`. The run takes its files in their paths' order, `d/b` before `d.txt`.
#[test]
fn files_created_written_and_renamed_under_a_per_file_watch() {
    on(Watch::at("w").per_file())
        .with(Op::mkdir("w/d"))
        .with(Op::write("w/m", 1))
        .with(Op::write("w/old", 1))
        .at(1000, Op::write("w/z", 1))
        .at(1000, Op::write("w/d/b", 1))
        .at(1000, Op::write("w/d.txt", 1))
        .at(1000, Op::append("w/m", 1))
        .at(1000, Op::rename("w/old", "w/a"))
        .run()
        .pins(
            "
            2 idle
            2004 #1 held {a=1 d/{b=1} d.txt=1 m=2 z=1} per-file[a,d/b,d.txt,m,z]
            3504 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// `f.txt` truncated at 1500 and rewritten at 2300, inside the window `g.log` opened.
#[test]
fn a_truncation_inside_the_window_then_a_rewrite() {
    watch(DEFAULT)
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
            2 idle
            3302 #1 held {f.txt=16 g.log=2} diff m:[f.txt,g.log]
            3402 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

#[test]
fn a_truncation_inside_the_window_then_a_rewrite_structure_only() {
    watch(STRUCTURE)
        .with(Op::write("w/f.txt", 8))
        .at(1000, Op::write("w/trig.txt", 1))
        .at(1500, Op::truncate("w/f.txt"))
        .at(2300, Op::write("w/f.txt", 16))
        .command(1, Command::lasting(100))
        .until(7000)
        .run()
        .pins(
            "
            2 idle
            4008 #1 held {f.txt=16 trig.txt=1} diff c:[trig.txt] m:[f.txt]
            4110 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// A delete, then an in-place rewrite inside the `settle`.
#[test]
fn a_delete_then_a_rewrite_inside_the_settle_structure_only() {
    watch(STRUCTURE)
        .with(Op::write("w/f.txt", 8))
        .with(Op::write("w/victim", 1))
        .at(1000, Op::remove("w/victim"))
        .at(1500, Op::write("w/f.txt", 16))
        .run()
        .pins(
            "
            2 idle
            3004 #1 held {f.txt=16} diff d:[victim] m:[f.txt]
            3306 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// `one` and `two` at `w`, of one mask, `one` settling in 500 ms and `two` in three seconds: each
/// waits its own settle. `trig` made at 1000.
#[test]
fn a_change_under_two_watches_of_one_mask_settling_apart() {
    on(Watch::at("w").named("one").settle(500))
        .watch(Watch::at("w").named("two").settle(3000))
        .at(1000, Op::write("w/trig", 1))
        .run()
        .pins(
            "
            2 one idle
            2 two idle
            1504 one #1 held {trig=1} diff c:[trig]
            1804 one idle
            4004 two #1 held {trig=1} diff c:[trig]
            4304 two idle
            end one: idle; view = disk; reference = disk
            end two: idle; view = disk; reference = disk
            ",
        );
}

/// An outer watch at `w` and an inner one at `w/in`: `in/x` made at 1000, and the inner watch
/// detached at 1200, while its burst is under way: it is gone then.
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
            2 in idle
            2 w idle
            1200 in gone
            2004 w #1 held {a=1 in/{b=1 x=1}} diff c:[in/x]
            2304 w idle
            end w: idle; view = disk; reference = disk
            ",
        );
}

/// An outer watch at `w` and an inner one at `w/in`: `in/x` made at 1000, and the inner watch's
/// command lasting two seconds; the outer watch, draining for it, detached half a second into it.
/// It is gone at its removal, and no read is taken for it.
#[test]
fn an_outer_watch_detached_while_it_drains_for_an_inner() {
    Scenario::new()
        .with(Op::mkdir("w"))
        .with(Op::write("w/a", 1))
        .with(Op::mkdir("w/in"))
        .with(Op::write("w/in/b", 1))
        .watch(Watch::at("w").events(DEFAULT).detached(At::fire_of("in", 1, 500)))
        .watch(Watch::at("w/in").named("in").events(DEFAULT))
        .at(1000, Op::write("w/in/x", 1))
        .command_of("in", 1, Command::lasting(2000))
        .run()
        .pins(
            "
            2 in idle
            2 w idle
            2004 in #1 held {b=1 x=1} diff c:[x]
            2504 w gone
            4004 in idle
            end in: idle; view = disk; reference = disk
            ",
        );
}
