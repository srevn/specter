//! C: from the command's exit to rest.

use super::{DEFAULT, STRUCTURE, on, primed, replacing, w};
use specter_bin::testkit::world::{At, Command, Op, Scenario, Watch};
use specter_core::ClassSet;

/// `a` in the tree, and `trig` made at 1000: one run, at 2004.
fn triggered(events: ClassSet) -> Scenario {
    w(events).with(Op::write("w/a", 1)).at(1000, Op::write("w/trig", 1))
}

/// C1, F1: a command that writes nothing.
#[test]
fn c01_a_quiet_command() {
    triggered(DEFAULT).run().pins(
        "
        4 idle
        2004 #1 held {a=1 trig=1} diff c:[trig]
        2304 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// C2, F1.
#[test]
fn c02_a_quiet_command_structure_only() {
    triggered(STRUCTURE).run().pins(
        "
        4 idle
        2004 #1 held {a=1 trig=1} diff c:[trig]
        2306 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// C3, F1, H6: the command makes a file and exits; nothing follows.
#[test]
fn c03_the_command_makes_a_file() {
    triggered(DEFAULT).at(At::fire(1, 50), Op::write("w/out", 1)).run().pins(
        "
        4 idle
        2004 #1 held {a=1 trig=1} diff c:[trig]
        2306 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// C3, F1, H6.
#[test]
fn c03_the_command_makes_a_file_structure_only() {
    triggered(STRUCTURE).at(At::fire(1, 50), Op::write("w/out", 1)).run().pins(
        "
        4 idle
        2004 #1 held {a=1 trig=1} diff c:[trig]
        2306 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// Another program appends from a second into a 3-second command to after its exit.
#[test]
fn c04_an_append_across_the_exit() {
    (0..20)
        .fold(w(DEFAULT).with(Op::write("w/big.bin", 0)), |s, i| {
            s.at(At::fire(1, 1000 + 200 * i), Op::append("w/big.bin", 1))
        })
        .at(1000, Op::write("w/trigger.txt", 1))
        .command(1, Command::lasting(3000))
        .run()
        .pins(
            "
            4 idle
            2004 #1 held {big.bin=0 trigger.txt=1} diff c:[trigger.txt]
            5006 idle
            7806 #2 held {big.bin=20 trigger.txt=1} diff m:[big.bin]
            8106 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

#[test]
fn c04_a_delete_after_the_exit() {
    w(DEFAULT)
        .with(Op::write("w/victim.txt", 1))
        .at(1000, Op::write("w/trig", 1))
        .at(At::exit(1, 400), Op::remove("w/victim.txt"))
        .run()
        .pins(
            "
            4 idle
            2004 #1 held {trig=1 victim.txt=1} diff c:[trig]
            2304 idle
            3706 #2 held {trig=1} diff d:[victim.txt]
            4006 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// C4: a quiet run; `x` made a millisecond after its exit.
#[test]
fn c04_a_create_just_after_a_quiet_exit() {
    triggered(DEFAULT).at(At::exit(1, 1), Op::write("w/x", 1)).run().pins(
        "
        4 idle
        2004 #1 held {a=1 trig=1} diff c:[trig]
        2304 idle
        3309 #2 held {a=1 trig=1 x=1} diff c:[x]
        3609 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// C4: `locked/`, which the command never touches, is unreadable from its exit to 5 ms after it; an
/// append lands 490 ms after the exit.
#[test]
fn c04_a_change_after_a_directory_unreadable_across_a_quiet_exit() {
    w(DEFAULT)
        .with(Op::mkdir("w/locked"))
        .with(Op::write("w/big.bin", 1))
        .at(1000, Op::append("w/big.bin", 1))
        .at(At::fire(1, 300), Op::chmod("w/locked", 0o000))
        .at(At::exit(1, 5), Op::chmod("w/locked", 0o755))
        .at(At::exit(1, 490), Op::append("w/big.bin", 1))
        .run()
        .pins(
            "
            4 idle
            2002 #1 held {big.bin=2 locked/{}} diff m:[big.bin]
            2302 idle
            3794 #2 held {big.bin=3 locked/{}} diff m:[big.bin]
            4094 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

#[test]
fn c05_a_delete_after_the_exit_structure_only() {
    w(STRUCTURE)
        .with(Op::write("w/victim.txt", 1))
        .at(1000, Op::write("w/trig", 1))
        .at(At::exit(1, 400), Op::remove("w/victim.txt"))
        .run()
        .pins(
            "
            4 idle
            2004 #1 held {trig=1 victim.txt=1} diff c:[trig]
            2306 idle
            3706 #2 held {trig=1} diff d:[victim.txt]
            4008 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

#[test]
fn c05_a_create_half_a_settle_after_the_exit_structure_only() {
    triggered(STRUCTURE).at(At::exit(1, 500), Op::write("w/x", 1)).run().pins(
        "
        4 idle
        2004 #1 held {a=1 trig=1} diff c:[trig]
        2306 idle
        3808 #2 held {a=1 trig=1 x=1} diff c:[x]
        4110 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// `a/f` and `b/g` in the tree, and `trig` made at 1000: one run, at 2004, whose two-second command
/// appends to `a/f` 100 ms in; the exit's walk reads at exit + 1.
pub(super) fn writing_one_branch() -> Scenario {
    super::b::running_for_two_seconds(
        w(DEFAULT)
            .with(Op::mkdir("w/a"))
            .with(Op::write("w/a/f", 1))
            .with(Op::mkdir("w/b"))
            .with(Op::write("w/b/g", 1)),
    )
    .at(At::fire(1, 100), Op::append("w/a/f", 1))
}

/// The command appends to `b/g` too, 200 ms in, and makes `a/` unreadable 1900 ms in, so the exit's
/// walk is refused.
fn locked_before_the_exit() -> Scenario {
    writing_one_branch()
        .at(At::fire(1, 200), Op::append("w/b/g", 1))
        .at(At::fire(1, 1900), Op::chmod("w/a", 0o000))
}

/// C6, F7: `a/` readable again 500 ms after the exit, and `trig` appended 200 ms later.
#[test]
fn c06_a_change_after_a_refused_exit_read() {
    locked_before_the_exit()
        .at(At::exit(1, 500), Op::chmod("w/a", 0o755))
        .at(At::exit(1, 700), Op::append("w/trig", 1))
        .run()
        .pins(
            "
            4 idle
            2004 #1 held {a/{f=1} b/{g=1} trig=1} diff c:[trig]
            4006 idle
            6708 #2 held {a/{f=2} b/{g=2} trig=2} diff m:[a/f,b/g,trig]
            7008 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// C6, C12: `a/` left unreadable, and `trig` appended 700 ms after the exit.
#[test]
fn c06_a_change_after_a_refused_exit_read_left_locked() {
    locked_before_the_exit().at(At::exit(1, 700), Op::append("w/trig", 1)).run().pins(
        "
        4 idle
        2004 #1 held {a/{f=1} b/{g=1} trig=1} diff c:[trig]
        4006 idle
        12706 idle
        end: idle; disk {a/(denied) b/{g=2} trig=2}; view {a/{f=1} b/{g=1} trig=1}; \
        reference {a/{f=1} b/{g=1} trig=1}
        ",
    );
}

/// C6: `a/`, the branch the run wrote, unreadable from a millisecond after the exit, before the
/// exit's walk reads, to 500 ms after it; `trig` appended 200 ms later.
#[test]
fn c06_the_branch_the_run_wrote_made_unreadable_before_the_exits_read() {
    writing_one_branch()
        .at(At::exit(1, 1), Op::chmod("w/a", 0o000))
        .at(At::exit(1, 500), Op::chmod("w/a", 0o755))
        .at(At::exit(1, 700), Op::append("w/trig", 1))
        .run()
        .pins(
            "
            4 idle
            2004 #1 held {a/{f=1} b/{g=1} trig=1} diff c:[trig]
            4006 idle
            6708 #2 held {a/{f=2} b/{g=1} trig=2} diff m:[a/f,trig]
            7008 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// C6: `w` unsearchable (mode 0600) from a millisecond after the exit, before the exit's walk reads,
/// to 500 ms after it; `trig` appended 200 ms later.
#[test]
fn c06_the_anchor_made_unsearchable_before_the_exits_read() {
    writing_one_branch()
        .at(At::exit(1, 1), Op::chmod("w", 0o600))
        .at(At::exit(1, 500), Op::chmod("w", 0o755))
        .at(At::exit(1, 700), Op::append("w/trig", 1))
        .run()
        .pins(
            "
            4 idle
            2004 #1 held {a/{f=1} b/{g=1} trig=1} diff c:[trig]
            4006 idle
            6708 #2 held {a/{f=2} b/{g=1} trig=2} diff m:[a/f,trig]
            7008 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// C7, F3: `a/n` made a millisecond after the exit, in the branch the run wrote.
#[test]
fn c07_a_create_the_exits_walk_reads() {
    writing_one_branch().at(At::exit(1, 1), Op::write("w/a/n", 1)).run().pins(
        "
        4 idle
        2004 #1 held {a/{f=1} b/{g=1} trig=1} diff c:[trig]
        5007 #2 held {a/{f=2 n=1} b/{g=1} trig=1} diff c:[a/n]
        5307 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// C7's control: `a/n` made two milliseconds after the exit.
#[test]
fn c07_a_create_the_exits_walk_does_not_read() {
    writing_one_branch().at(At::exit(1, 2), Op::write("w/a/n", 1)).run().pins(
        "
        4 idle
        2004 #1 held {a/{f=1} b/{g=1} trig=1} diff c:[trig]
        5010 #2 held {a/{f=2 n=1} b/{g=1} trig=1} diff c:[a/n]
        5310 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// `a/e`, beside the file the run writes, appended `after` ms past the exit.
fn appended_after_the_exit(after: u64) -> Scenario {
    writing_one_branch().with(Op::write("w/a/e", 1)).at(At::exit(1, after), Op::append("w/a/e", 1))
}

/// C7, F3, C14: the append lands before the exit's walk reads, and the burst it restarts counts its
/// window from the append.
#[test]
fn c07_an_append_the_exits_walk_reads() {
    appended_after_the_exit(1).run().pins(
        "
        4 idle
        2004 #1 held {a/{e=1 f=1} b/{g=1} trig=1} diff c:[trig]
        5007 #2 held {a/{e=2 f=2} b/{g=1} trig=1} diff m:[a/e]
        5307 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// C7's control: the append lands after the exit's walk read.
#[test]
fn c07_an_append_the_exits_walk_does_not_read() {
    appended_after_the_exit(2).run().pins(
        "
        4 idle
        2004 #1 held {a/{e=1 f=1} b/{g=1} trig=1} diff c:[trig]
        5008 #2 held {a/{e=2 f=2} b/{g=1} trig=1} diff m:[a/e]
        5308 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// The delete lands at exit + 1003, after the exit's walk read: it runs.
#[test]
fn c07_a_delete_the_exits_walk_does_not_read_structure_only() {
    w(STRUCTURE)
        .with(Op::write("w/victim.txt", 1))
        .at(1000, Op::write("w/trig", 1))
        .at(At::exit(1, 1003), Op::remove("w/victim.txt"))
        .run()
        .pins(
            "
            4 idle
            2004 #1 held {trig=1 victim.txt=1} diff c:[trig]
            2306 idle
            4309 #2 held {trig=1} diff d:[victim.txt]
            4611 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// `b/n` made a millisecond after the exit, outside the branch the run wrote.
#[test]
fn a_create_in_another_branch_before_the_exits_read() {
    writing_one_branch().at(At::exit(1, 1), Op::write("w/b/n", 1)).run().pins(
        "
        4 idle
        2004 #1 held {a/{f=1} b/{g=1} trig=1} diff c:[trig]
        5010 #2 held {a/{f=2} b/{g=1 n=1} trig=1} diff c:[b/n]
        5310 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn a_create_in_another_branch_after_the_exits_read() {
    writing_one_branch().at(At::exit(1, 2), Op::write("w/b/n", 1)).run().pins(
        "
        4 idle
        2004 #1 held {a/{f=1} b/{g=1} trig=1} diff c:[trig]
        5010 #2 held {a/{f=2} b/{g=1 n=1} trig=1} diff c:[b/n]
        5310 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn an_append_in_another_branch_before_the_exits_read() {
    writing_one_branch().at(At::exit(1, 1), Op::append("w/b/g", 1)).run().pins(
        "
        4 idle
        2004 #1 held {a/{f=1} b/{g=1} trig=1} diff c:[trig]
        5007 #2 held {a/{f=2} b/{g=2} trig=1} diff m:[b/g]
        5307 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn an_append_in_another_branch_after_the_exits_read() {
    writing_one_branch().at(At::exit(1, 2), Op::append("w/b/g", 1)).run().pins(
        "
        4 idle
        2004 #1 held {a/{f=1} b/{g=1} trig=1} diff c:[trig]
        5008 #2 held {a/{f=2} b/{g=2} trig=1} diff m:[b/g]
        5308 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// `a/`, the branch the run wrote, removed a millisecond after the exit.
#[test]
fn the_branch_the_run_wrote_removed_before_the_exits_read() {
    writing_one_branch().at(At::exit(1, 1), Op::remove_all("w/a")).run().pins(
        "
        4 idle
        2004 #1 held {a/{f=1} b/{g=1} trig=1} diff c:[trig]
        5007 #2 held {b/{g=1} trig=1} diff d:[a,a/f]
        5307 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// A second watch of `w`, under another mask and so on a Profile of its own, attaches 500 ms into
/// the run; a second name made for `b/g` outside the tree half a second later opens its burst, whose
/// closing read is sent in the first watch's exit instant. `b/g` is saved a millisecond after the
/// exit, so that read binds the new file while the first watch's walk is in flight.
#[test]
fn a_file_another_watch_binds_replaced_inside_the_exits_read() {
    writing_one_branch()
        .watch(
            Watch::at("w")
                .named("w2")
                .events(DEFAULT | ClassSet::METADATA)
                .attached(At::fire(1, 500)),
        )
        .at(At::fire(1, 1000), Op::link("w/b/g", "g.link"))
        .at(At::exit(1, 1), Op::write("w/b/g.tmp", 3))
        .at(At::exit(1, 1), Op::rename("w/b/g.tmp", "w/b/g"))
        .run()
        .pins(
            "
            4 w idle
            2004 w #1 held {a/{f=1} b/{g=1} trig=1} diff c:[trig]
            2506 w2 idle
            5008 w2 #1 held {a/{f=2} b/{g=3} trig=1} diff c:[b/g] d:[b/g]
            5010 w #2 held {a/{f=2} b/{g=3} trig=1} diff c:[b/g] d:[b/g]
            5308 w2 idle
            5310 w idle
            end w: idle; view = disk; reference = disk
            end w2: idle; view = disk; reference = disk
            ",
        );
}

/// A process the command left behind appends after the exit.
#[test]
fn c08_a_writer_left_behind() {
    [200, 500, 800, 1100]
        .into_iter()
        .fold(triggered(DEFAULT).with(Op::write("w/log", 1)), |s, after| {
            s.at(At::exit(1, after), Op::append("w/log", 1))
        })
        .at(At::fire(1, 50), Op::write("w/out", 1))
        .run()
        .pins(
            "
            4 idle
            2004 #1 held {a=1 log=1 trig=1} diff c:[trig]
            2306 idle
            4406 #2 held {a=1 log=5 out=1 trig=1} diff m:[log]
            4706 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

#[test]
fn c09_a_writer_left_behind_creates_structure_only() {
    triggered(STRUCTURE)
        .at(At::fire(1, 50), Op::write("w/out", 1))
        .at(At::exit(1, 400), Op::write("w/c1", 1))
        .at(At::exit(1, 800), Op::write("w/c2", 1))
        .at(At::exit(1, 1200), Op::write("w/c3", 1))
        .run()
        .pins(
            "
            4 idle
            2004 #1 held {a=1 trig=1} diff c:[trig]
            2306 idle
            4508 #2 held {a=1 c1..c3=1 out=1 trig=1} diff c:[c1..c3]
            4810 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// The command makes `out/` with `o1`; `out/x` lands after the last walk's read.
#[test]
fn c10_a_create_in_a_directory_the_run_made_structure_only() {
    triggered(STRUCTURE)
        .at(At::fire(1, 50), Op::mkdir("w/out"))
        .at(At::fire(1, 60), Op::write("w/out/o1", 1))
        .at(At::exit(1, 1004), Op::write("w/out/x", 1))
        .run()
        .pins(
            "
            4 idle
            2004 #1 held {a=1 trig=1} diff c:[trig]
            2306 idle
            4312 #2 held {a=1 out/{o1=1 x=1} trig=1} diff c:[out/x]
            4614 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// C11, F9.
#[test]
fn c11_a_failed_run_then_a_change() {
    triggered(DEFAULT)
        .at(At::fire(1, 50), Op::write("w/out", 1))
        .command(1, Command::default().failed())
        .at(6000, Op::write("w/new", 1))
        .run()
        .pins(
            "
            4 idle
            2004 #1 held {a=1 trig=1} diff c:[trig]
            2306 idle
            7004 #2 held {a=1 new=1 out=1 trig=1} diff c:[new,out,trig]
            7304 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// C11, F9: a failed run, then a change that nets to nothing.
#[test]
fn c11_a_failed_run_then_a_net_zero_change_structure_only() {
    primed(w(STRUCTURE))
        .command(1, Command::default().failed())
        .at(7000, Op::write("w/tmp", 1))
        .at(7400, Op::remove("w/tmp"))
        .run()
        .pins(
            "
            4 idle
            2004 #1 held {prime.txt=1} diff c:[prime.txt]
            2306 idle
            8402 #2 held {prime.txt=1} diff c:[prime.txt]
            8704 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// Two watches of one mask at `w`, on one Profile: `trig` at 1000, whose run fails for the first
/// watch alone; `new` made at 6000.
#[test]
fn c11_a_run_failing_for_one_of_two_watches_of_one_mask() {
    Scenario::new()
        .with(Op::mkdir("w"))
        .watch(Watch::at("w").named("one"))
        .watch(Watch::at("w").named("two"))
        .at(1000, Op::write("w/trig", 1))
        .command(1, Command::default().failed())
        .at(6000, Op::write("w/new", 1))
        .run()
        .pins(
            "
            4 one idle
            2004 one #1 held {trig=1} diff c:[trig]
            2004 two #1 held {trig=1} diff c:[trig]
            2304 one idle
            7004 one #2 held {new=1 trig=1} diff c:[new,trig]
            7004 two #2 held {new=1 trig=1} diff c:[new,trig]
            7304 one idle
            end one: idle; view = disk; reference = disk
            ",
        );
}

/// The watch runs once at `prime.txt`; at 4000 `w` is replaced by a directory holding `n`, and the
/// run the restored anchor starts fails; `later` is moved in at 9000. `later` is made outside `w`
/// before `prime.txt`'s number is freed, so no file system can hand it that number, which would pair
/// the two as a rename in the third run's diff.
#[test]
fn c11_a_failed_run_on_an_anchor_lost_and_restored() {
    replacing("w", &["n"])
        .into_iter()
        .fold(primed(w(DEFAULT)).with(Op::write("later", 1)), |s, op| s.at(4000, op))
        .command(2, Command::default().failed())
        .at(9000, Op::rename("later", "w/later"))
        .run()
        .pins(
            "
            4 idle
            2004 #1 held {prime.txt=1} diff c:[prime.txt]
            2304 idle
            4000 pending
            5006 #2 held {n=1} diff c:[n] d:[prime.txt]
            5306 idle
            10004 #3 held {later=1 n=1} diff c:[later,n] d:[prime.txt]
            10304 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// The run makes `out/o1`; `d/` is unreadable from fire + 100, before the exit's read, to exit +
/// 6000, past `max_settle`: the read after the exit is not whole, so `out/` never enters the view.
fn unreadable_after_the_exit() -> Scenario {
    primed(on(Watch::at("w").events(STRUCTURE).max_settle(4000)).with(Op::mkdir("w/d")))
        .at(At::fire(1, 50), Op::mkdir("w/out"))
        .at(At::fire(1, 60), Op::write("w/out/o1", 1))
        .at(At::fire(1, 100), Op::chmod("w/d", 0o000))
        .at(At::exit(1, 6000), Op::chmod("w/d", 0o755))
        .at(At::exit(1, 7000), Op::write("w/out/late.txt", 1))
}

/// C12, F8.
#[test]
fn c12_the_exits_read_unreadable_to_the_ceiling_structure_only() {
    unreadable_after_the_exit().until(15_000).run().pins(
        "
        4 idle
        2004 #1 held {d/{} prime.txt=1} diff c:[prime.txt]
        2306 idle
        end: idle; disk {d/{} out/{late.txt=1 o1=1} prime.txt=1}; view {d/{} prime.txt=1}; \
        reference {d/{} prime.txt=1}
        ",
    );
}

/// C12, F8: and a change the tree hears, later.
#[test]
fn c12_the_exits_read_unreadable_then_a_later_change_structure_only() {
    unreadable_after_the_exit()
        .at(At::exit(1, 9000), Op::write("w/later.txt", 1))
        .until(17_000)
        .run()
        .pins(
            "
            4 idle
            2004 #1 held {d/{} prime.txt=1} diff c:[prime.txt]
            2306 idle
            12308 #2 held {d/{} later.txt=1 out/{late.txt=1 o1=1} prime.txt=1} diff \
            c:[later.txt,out,out/late.txt,out/o1]
            12610 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// Two watches, `w` and `w/in`: `in/trig` at 1000, and `in`'s command makes `in/out`.
fn nested(events: ClassSet) -> Scenario {
    Scenario::new()
        .with(Op::mkdir("w"))
        .with(Op::write("w/a", 1))
        .with(Op::mkdir("w/in"))
        .with(Op::write("w/in/b", 1))
        .watch(Watch::at("w").events(events))
        .watch(Watch::at("w/in").named("in").events(events))
        .at(1000, Op::write("w/in/trig", 1))
        .at(At::fire_of("in", 1, 100), Op::write("w/in/out", 1))
        .until(16_000)
}

/// C13, F14: the outer watch through the inner's tail.
#[test]
fn c13_an_inner_watchs_tail_under_an_outer() {
    nested(DEFAULT).run().pins(
        "
        4 w idle
        6 in idle
        2004 in #1 held {b=1 trig=1} diff c:[trig]
        2306 in idle
        3108 w #1 held {a=1 in/{b=1 out=1 trig=1}} diff c:[in/out,in/trig]
        3408 w idle
        end w: idle; view = disk; reference = disk
        end in: idle; view = disk; reference = disk
        ",
    );
}

/// C13, F14.
#[test]
fn c13_an_inner_watchs_tail_under_an_outer_structure_only() {
    nested(STRUCTURE).run().pins(
        "
        4 w idle
        6 in idle
        2004 in #1 held {b=1 trig=1} diff c:[trig]
        2306 in idle
        3108 w #1 held {a=1 in/{b=1 out=1 trig=1}} diff c:[in/out,in/trig]
        3410 w idle
        end w: idle; view = disk; reference = disk
        end in: idle; view = disk; reference = disk
        ",
    );
}

/// The command writes `out` 100 ms in; the watcher's queue overflows a millisecond after the exit,
/// inside the exit's read.
#[test]
fn an_overflow_inside_the_exits_read() {
    super::b::running_for_two_seconds(w(DEFAULT))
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
