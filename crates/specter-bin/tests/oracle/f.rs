//! F: the read at the exit.

use super::{DEFAULT, STRUCTURE, creates, on};
use specter_bin::testkit::world::{At, Command, Op, Scenario, Watch};
use specter_core::ClassSet;

/// `a/tmp` made at exit + 1, in the branch the run wrote, and removed at exit + `removed`.
fn net_zero_around_the_exits_read(removed: u64) -> Scenario {
    super::c::writing_one_branch()
        .at(At::exit(1, 1), Op::write("w/a/tmp", 1))
        .at(At::exit(1, removed), Op::remove("w/a/tmp"))
}

/// Removed before the walk's answer.
#[test]
fn f04_a_net_zero_change_straddling_the_exits_read() {
    net_zero_around_the_exits_read(2).run().pins(
        "
        4 idle
        2004 #1 held {a/{f=1} b/{g=1} trig=1} diff c:[trig]
        5008 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// Removed before the walk's read.
#[test]
fn f04_a_net_zero_change_before_the_exits_read() {
    net_zero_around_the_exits_read(1).run().pins(
        "
        4 idle
        2004 #1 held {a/{f=1} b/{g=1} trig=1} diff c:[trig]
        5007 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// F5: the command's last act appends to `d/f` in its exit's instant, after the drain, so the note
/// is stepped after the completion.
#[test]
fn f05_the_commands_last_write_heard_after_its_exit() {
    super::b::running_for_two_seconds(
        super::w(DEFAULT).with(Op::mkdir("w/d")).with(Op::write("w/d/f", 1)),
    )
    .after_drain(At::fire(1, 2000), Op::append("w/d/f", 1))
    .run()
    .pins(
        "
        4 idle
        2004 #1 held {d/{f=1} trig=1} diff c:[trig]
        4004 idle
        5007 #2 held {d/{f=2} trig=1} diff m:[d/f]
        5307 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// The command makes `out`; another program appends to it before the exit's read binds its watch.
#[test]
fn f06_a_write_after_the_exit_into_a_file_the_run_made() {
    super::w(DEFAULT)
        .with(Op::write("w/a", 1))
        .at(1000, Op::write("w/trig", 1))
        .at(At::fire(1, 100), Op::write("w/out", 1))
        .at(At::exit(1, 1), Op::append("w/out", 1))
        .run()
        .pins(
            "
            4 idle
            2004 #1 held {a=1 trig=1} diff c:[trig]
            2306 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// The command makes `out/` with `o1`; another program makes `out/x` after the exit walk's read.
#[test]
fn f06_a_create_after_the_exit_in_a_directory_the_run_made_structure_only() {
    super::w(STRUCTURE)
        .with(Op::write("w/a", 1))
        .at(1000, Op::write("w/trig", 1))
        .at(At::fire(1, 100), Op::mkdir("w/out"))
        .at(At::fire(1, 100), Op::write("w/out/o1", 1))
        .at(At::exit(1, 2), Op::write("w/out/x", 1))
        .run()
        .pins(
            "
            4 idle
            2004 #1 held {a=1 trig=1} diff c:[trig]
            3310 #2 held {a=1 out/{o1=1 x=1} trig=1} diff c:[out/x]
            3612 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// F9, C11: a per-file Sub's run fails, then a change.
#[test]
fn f09_a_failed_per_file_run_then_a_change() {
    on(Watch::at("w").per_file().events(DEFAULT))
        .with(Op::write("w/a", 1))
        .at(1000, Op::write("w/trig", 1))
        .at(At::fire(1, 100), Op::write("w/out", 1))
        .command(1, Command::default().failed())
        .at(6000, Op::write("w/new", 1))
        .run()
        .pins(
            "
            4 idle
            2004 #1 held {a=1 trig=1} per-file[trig]
            2306 idle
            7004 #2 held {a=1 new=1 out=1 trig=1} per-file[trig,new]
            7604 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// `f01` … made every 300 ms from 1000, under a deadline of 4 s.
fn forced(events: ClassSet, n: usize) -> Scenario {
    creates(on(Watch::at("w").events(events).max_settle(4000)), "f", 1000, 300, n)
}

#[test]
fn f10_a_forced_fire_the_writer_going_on() {
    forced(DEFAULT, 24).run().pins(
        "
        4 idle
        5002 #1 forced held {f01..f14=1} diff c:[f01..f14]
        5304 idle
        8904 #2 held {f01..f24=1} diff c:[f16..f24]
        9204 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// F10, A13, H14.
#[test]
fn f10_a_forced_fire_the_writer_going_on_structure_only() {
    forced(STRUCTURE, 24).run().pins(
        "
        4 idle
        5002 #1 forced held {f01..f14=1} diff c:[f01..f14]
        5304 idle
        8904 #2 held {f01..f24=1} diff c:[f16..f24]
        9206 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// `f15` lands at 5002, after the forced walk's read at 5001: the walk is kept and is the burst's
/// last, and `f15` crosses the fire to the burst its rebase restarts, which runs it.
#[test]
fn f11_an_entry_made_just_after_the_forced_walks_read() {
    forced(DEFAULT, 14).at(5002, Op::write("w/f15", 1)).run().pins(
        "
        4 idle
        5002 #1 forced held {f01..f15=1} view {f01..f14=1} diff c:[f01..f14]
        6307 #2 held {f01..f15=1} diff c:[f15]
        6607 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// F11, F10: `f15` lands at 5002, after the forced walk's read, and the writer goes on every 300 ms
/// to 7402, while the command writes `out` 50 ms into its run.
#[test]
fn f11_an_entry_made_just_after_the_forced_walks_read_the_writer_going_on() {
    forced(DEFAULT, 14)
        .at(5002, Op::write("w/f15", 1))
        .at(At::fire(1, 50), Op::write("w/out", 1))
        .each(5302, 300, (16..=23).map(|i| Op::write(format!("w/f{i}"), 1)))
        .run()
        .pins(
            "
            4 idle
            5002 #1 forced held {f01..f15=1} view {f01..f14=1} diff c:[f01..f14]
            8406 #2 held {f01..f23=1 out=1} diff c:[f15..f23,out]
            8706 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// `f15` lands at 5002, after the forced walk's read; the command lasts two seconds, and `f15` is
/// appended a millisecond before its exit and again at 7100.
#[test]
fn f11_an_entry_made_just_after_the_forced_walks_read_appended_across_the_exit() {
    forced(DEFAULT, 14)
        .at(5002, Op::write("w/f15", 1))
        .command(1, Command::lasting(2000))
        .at(At::fire(1, 1999), Op::append("w/f15", 1))
        .at(7100, Op::append("w/f15", 1))
        .run()
        .pins(
            "
            4 idle
            5002 #1 forced held {f01..f15=1} view {f01..f14=1} diff c:[f01..f14]
            8102 #2 held {f01..f14=1 f15=3} diff c:[f15]
            8402 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// `f15` lands at 5002, after the forced walk's read; the two-second command appends to it 100 ms
/// in and makes `out` 50 ms later.
#[test]
fn f11_an_entry_made_just_after_the_forced_walks_read_appended_by_the_command() {
    forced(DEFAULT, 14)
        .at(5002, Op::write("w/f15", 1))
        .command(1, Command::lasting(2000))
        .at(At::fire(1, 100), Op::append("w/f15", 1))
        .at(At::fire(1, 150), Op::write("w/out", 1))
        .run()
        .pins(
            "
            4 idle
            5002 #1 forced held {f01..f15=1} view {f01..f14=1} diff c:[f01..f14]
            8006 #2 held {f01..f14=1 f15=2 out=1} diff c:[f15,out]
            8306 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// `late` made at 5001, as the forced walk reads, and appended a millisecond later, before the fire's
/// commit binds its watch.
#[test]
fn f11_a_write_between_the_forced_walks_read_and_the_watch() {
    forced(DEFAULT, 14)
        .at(5001, Op::write("w/late", 1))
        .at(At::read("w/late", 1), Op::append("w/late", 1))
        .run()
        .pins(
            "
            4 idle
            5002 #1 forced held {f01..f14=1 late=2} view {f01..f14=1 late=1} diff c:[f01..f14,late]
            6304 #2 held {f01..f14=1 late=2} diff m:[late]
            6604 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// `tmp` made every 400 ms from 1000 and removed 200 ms after each, through the deadline at 5000,
/// so the forced walk reads the tree the watch rests on; `late` made at 5002, after that read.
#[test]
fn f11_an_entry_made_just_after_a_forced_read_of_an_unchanged_tree() {
    on(Watch::at("w").max_settle(4000))
        .every(1000, 4600, 400, &Op::write("w/tmp", 1))
        .every(1200, 4800, 400, &Op::remove("w/tmp"))
        .at(5002, Op::write("w/late", 1))
        .run()
        .pins(
            "
            4 idle
            6006 #1 held {late=1} diff c:[late]
            6306 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// `d/` is unreadable from 1500 to 6000, past the deadline at 5000, so the burst's closing reads
/// are denied and it abandons at 5002. The look at `nd/`'s arrival read before `d/` closed: `nd/`
/// is in the view and watched, so its write at 7000 runs, with what the abandoned burst named.
#[test]
fn f12_a_forced_walk_the_walker_is_denied_structure_only() {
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
            4 idle
            5002 idle
            8004 #1 held {d/{f=1} nd/{inner.txt=1}} diff c:[nd,nd/inner.txt]
            8306 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// B6's command writes as it dies, 5 ms after its stop: the write is the run's, read by the read
/// after the run's last completion, and the run failed, so its input stays out of the reference.
#[test]
fn f13_the_command_writes_as_it_dies() {
    super::b::hung(Watch::at("w"))
        .command(1, Command::default().hung().dying(5))
        .at(At::fire(1, 8003), Op::write("w/late", 1))
        .run()
        .pins(
            "
            4 idle
            1504 #1 held {a=1 trig=1} diff c:[trig]
            9511 idle
            end: idle; disk {a=1 late=1 trig=1}; view = disk; reference {a=1}
            ",
        );
}
