//! From the command's exit to rest.

use super::{
    DEFAULT, STRUCTURE, creates, hung, on, primed, replacing, running_for_two_seconds, watch,
};
use specter_bin::testkit::world::{At, Command, Op, Scenario, Watch};
use specter_core::ClassSet;

/// `a` in the tree, and `trig` made at 1000: one run, at 2004.
fn triggered(events: ClassSet) -> Scenario {
    watch(events).with(Op::write("w/a", 1)).at(1000, Op::write("w/trig", 1))
}

/// A command that writes nothing.
#[test]
fn a_quiet_command() {
    triggered(DEFAULT).run().pins(
        "
        2 idle
        2004 #1 held {a=1 trig=1} diff c:[trig]
        2304 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn a_quiet_command_structure_only() {
    triggered(STRUCTURE).run().pins(
        "
        2 idle
        2004 #1 held {a=1 trig=1} diff c:[trig]
        2306 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// The command makes a file and exits; nothing follows.
#[test]
fn the_command_makes_a_file() {
    triggered(DEFAULT).at(At::fire(1, 50), Op::write("w/out", 1)).run().pins(
        "
        2 idle
        2004 #1 held {a=1 trig=1} diff c:[trig]
        2306 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn the_command_makes_a_file_structure_only() {
    triggered(STRUCTURE).at(At::fire(1, 50), Op::write("w/out", 1)).run().pins(
        "
        2 idle
        2004 #1 held {a=1 trig=1} diff c:[trig]
        2306 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// Another program appends from a second into a 3-second command to after its exit.
#[test]
fn an_append_across_the_exit() {
    (0..20)
        .fold(watch(DEFAULT).with(Op::write("w/big.bin", 0)), |scenario, index| {
            scenario.at(At::fire(1, 1000 + 200 * index), Op::append("w/big.bin", 1))
        })
        .at(1000, Op::write("w/trigger.txt", 1))
        .command(1, Command::lasting(3000))
        .run()
        .pins(
            "
            2 idle
            2004 #1 held {big.bin=0 trigger.txt=1} diff c:[trigger.txt]
            5006 idle
            7806 #2 held {big.bin=20 trigger.txt=1} diff m:[big.bin]
            8106 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

#[test]
fn a_delete_after_the_exit() {
    watch(DEFAULT)
        .with(Op::write("w/victim.txt", 1))
        .at(1000, Op::write("w/trig", 1))
        .at(At::exit(1, 400), Op::remove("w/victim.txt"))
        .run()
        .pins(
            "
            2 idle
            2004 #1 held {trig=1 victim.txt=1} diff c:[trig]
            2304 idle
            3706 #2 held {trig=1} diff d:[victim.txt]
            4006 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// A quiet run; `x` made a millisecond after its exit.
#[test]
fn a_create_just_after_a_quiet_exit() {
    triggered(DEFAULT).at(At::exit(1, 1), Op::write("w/x", 1)).run().pins(
        "
        2 idle
        2004 #1 held {a=1 trig=1} diff c:[trig]
        2304 idle
        3309 #2 held {a=1 trig=1 x=1} diff c:[x]
        3609 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// `locked/`, which the command never touches, is unreadable from its exit to 5 ms after it; an
/// append lands 490 ms after the exit.
#[test]
fn a_change_after_a_directory_unreadable_across_a_quiet_exit() {
    watch(DEFAULT)
        .with(Op::mkdir("w/locked"))
        .with(Op::write("w/big.bin", 1))
        .at(1000, Op::append("w/big.bin", 1))
        .at(At::fire(1, 300), Op::chmod("w/locked", 0o000))
        .at(At::exit(1, 5), Op::chmod("w/locked", 0o755))
        .at(At::exit(1, 490), Op::append("w/big.bin", 1))
        .run()
        .pins(
            "
            2 idle
            2002 #1 held {big.bin=2 locked/{}} diff m:[big.bin]
            2302 idle
            3794 #2 held {big.bin=3 locked/{}} diff m:[big.bin]
            4094 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

#[test]
fn a_delete_after_the_exit_structure_only() {
    watch(STRUCTURE)
        .with(Op::write("w/victim.txt", 1))
        .at(1000, Op::write("w/trig", 1))
        .at(At::exit(1, 400), Op::remove("w/victim.txt"))
        .run()
        .pins(
            "
            2 idle
            2004 #1 held {trig=1 victim.txt=1} diff c:[trig]
            2306 idle
            3706 #2 held {trig=1} diff d:[victim.txt]
            4008 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

#[test]
fn a_create_half_a_settle_after_the_exit_structure_only() {
    triggered(STRUCTURE).at(At::exit(1, 500), Op::write("w/x", 1)).run().pins(
        "
        2 idle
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
fn writing_one_branch() -> Scenario {
    running_for_two_seconds(
        watch(DEFAULT)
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

/// `a/` readable again 500 ms after the exit, and `trig` appended 200 ms later.
#[test]
fn a_change_after_a_refused_exit_read() {
    locked_before_the_exit()
        .at(At::exit(1, 500), Op::chmod("w/a", 0o755))
        .at(At::exit(1, 700), Op::append("w/trig", 1))
        .run()
        .pins(
            "
            2 idle
            2004 #1 held {a/{f=1} b/{g=1} trig=1} diff c:[trig]
            4006 idle
            6708 #2 held {a/{f=2} b/{g=2} trig=2} diff m:[a/f,b/g,trig]
            7008 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// `a/` left unreadable, and `trig` appended 700 ms after the exit.
#[test]
fn a_change_after_a_refused_exit_read_left_locked() {
    locked_before_the_exit().at(At::exit(1, 700), Op::append("w/trig", 1)).run().pins(
        "
        2 idle
        2004 #1 held {a/{f=1} b/{g=1} trig=1} diff c:[trig]
        4006 idle
        12706 idle
        end: idle; disk {a/(denied) b/{g=2} trig=2}; view {a/{f=1} b/{g=1} trig=1}; \
        reference {a/{f=1} b/{g=1} trig=1}
        ",
    );
}

/// `a/`, the branch the run wrote, unreadable from a millisecond after the exit, before the exit's
/// walk reads, to 500 ms after it; `trig` appended 200 ms later.
#[test]
fn the_branch_the_run_wrote_made_unreadable_before_the_exits_read() {
    writing_one_branch()
        .at(At::exit(1, 1), Op::chmod("w/a", 0o000))
        .at(At::exit(1, 500), Op::chmod("w/a", 0o755))
        .at(At::exit(1, 700), Op::append("w/trig", 1))
        .run()
        .pins(
            "
            2 idle
            2004 #1 held {a/{f=1} b/{g=1} trig=1} diff c:[trig]
            4006 idle
            6708 #2 held {a/{f=2} b/{g=1} trig=2} diff m:[a/f,trig]
            7008 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// `w` unsearchable (mode 0600) from a millisecond after the exit, before the exit's walk reads, to
/// 500 ms after it; `trig` appended 200 ms later.
#[test]
fn the_anchor_made_unsearchable_before_the_exits_read() {
    writing_one_branch()
        .at(At::exit(1, 1), Op::chmod("w", 0o600))
        .at(At::exit(1, 500), Op::chmod("w", 0o755))
        .at(At::exit(1, 700), Op::append("w/trig", 1))
        .run()
        .pins(
            "
            2 idle
            2004 #1 held {a/{f=1} b/{g=1} trig=1} diff c:[trig]
            4006 idle
            6708 #2 held {a/{f=2} b/{g=1} trig=2} diff m:[a/f,trig]
            7008 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// `a/n` made a millisecond after the exit, in the branch the run wrote.
#[test]
fn a_create_the_exits_walk_reads() {
    writing_one_branch().at(At::exit(1, 1), Op::write("w/a/n", 1)).run().pins(
        "
        2 idle
        2004 #1 held {a/{f=1} b/{g=1} trig=1} diff c:[trig]
        5007 #2 held {a/{f=2 n=1} b/{g=1} trig=1} diff c:[a/n]
        5307 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// `a_create_the_exits_walk_reads`'s control: `a/n` made two milliseconds after the exit.
#[test]
fn a_create_the_exits_walk_does_not_read() {
    writing_one_branch().at(At::exit(1, 2), Op::write("w/a/n", 1)).run().pins(
        "
        2 idle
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

/// The append lands before the exit's walk reads, and the burst it restarts counts its window from
/// the append.
#[test]
fn an_append_the_exits_walk_reads() {
    appended_after_the_exit(1).run().pins(
        "
        2 idle
        2004 #1 held {a/{e=1 f=1} b/{g=1} trig=1} diff c:[trig]
        5007 #2 held {a/{e=2 f=2} b/{g=1} trig=1} diff m:[a/e]
        5307 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// `an_append_the_exits_walk_reads`'s control: the append lands after the exit's walk read.
#[test]
fn an_append_the_exits_walk_does_not_read() {
    appended_after_the_exit(2).run().pins(
        "
        2 idle
        2004 #1 held {a/{e=1 f=1} b/{g=1} trig=1} diff c:[trig]
        5008 #2 held {a/{e=2 f=2} b/{g=1} trig=1} diff m:[a/e]
        5308 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// The delete lands at exit + 1003, after the exit's walk read: it runs.
#[test]
fn a_delete_the_exits_walk_does_not_read_structure_only() {
    watch(STRUCTURE)
        .with(Op::write("w/victim.txt", 1))
        .at(1000, Op::write("w/trig", 1))
        .at(At::exit(1, 1003), Op::remove("w/victim.txt"))
        .run()
        .pins(
            "
            2 idle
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
        2 idle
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
        2 idle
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
        2 idle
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
        2 idle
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
        2 idle
        2004 #1 held {a/{f=1} b/{g=1} trig=1} diff c:[trig]
        5007 #2 held {b/{g=1} trig=1} diff d:[a,a/f]
        5307 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// `app/x/w` watched, holding `f` and `sub/s`, and `trig` made at 1000. The command of each run
/// writes `sub/out` alone, then renames `app` away and makes the path again, holding `remade`. No
/// watch says so: what one hears of its path is its own directory and the one above it.
fn remaking_its_path(remade: &[Op]) -> Scenario {
    let path = ["app", "app/x", "app/x/w"].map(Op::mkdir);
    let held = [Op::write("app/x/w/f", 1), Op::mkdir("app/x/w/sub"), Op::write("app/x/w/sub/s", 1)];
    let watched = path
        .iter()
        .chain(&held)
        .cloned()
        .fold(Scenario::new(), Scenario::with)
        .watch(Watch::at("app/x/w"))
        .at(1000, Op::write("app/x/w/trig", 1));
    (1..=3).fold(watched, |scenario, nth| {
        let left = scenario
            .at(At::fire(nth, 50), Op::write("app/x/w/sub/out", 1))
            .at(At::fire(nth, 100), Op::rename("app", format!("app.{nth}")));
        path.iter().chain(remade).cloned().fold(left, |s, op| s.at(At::fire(nth, 100), op))
    })
}

/// The path made again without `sub`, the directory the command wrote in.
#[test]
fn a_command_that_remakes_its_path_without_the_directory_it_wrote_in() {
    remaking_its_path(&[Op::write("app/x/w/f", 1)]).run().pins(
        "
        2 idle
        2004 #1 held {f=1 sub/{s=1} trig=1} diff c:[trig]
        2308 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// The path made again with `sub` in it, and a file made in it at 6000: the read after the run finds
/// another directory where the one it is sent for was, and another anchor above it. The command never
/// runs on its own work, and the new path is heard.
#[test]
fn a_command_that_remakes_its_path_with_the_directory_it_wrote_in() {
    let sub = [Op::mkdir("app/x/w/sub"), Op::write("app/x/w/sub/s", 1)];
    remaking_its_path(&sub).at(6000, Op::write("app/x/w/n", 1)).run().pins(
        "
        2 idle
        2004 #1 held {f=1 sub/{s=1} trig=1} diff c:[trig]
        2308 idle
        7004 #2 held {n=1 sub/{s=1}} diff c:[n]
        7308 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// A second watch on the path, whose closing read is sent a millisecond before the first's exit and
/// answered before the read after the run: it finds the path made again, and what it asks for tells
/// the first so. The first's command runs once all the same.
#[test]
fn a_path_its_command_remakes_found_by_another_watch_inside_the_exits_read() {
    let sub = [Op::mkdir("app/x/w/sub"), Op::write("app/x/w/sub/s", 1)];
    let watched = remaking_its_path(&sub).watch(Watch::at("app/x/w").named("second").settle(1500));
    (1..=3)
        .fold(watched, |scenario, nth| scenario.command(nth, Command::lasting(1553)))
        .run()
        .pins(
            "
            2 app/x/w idle
            2 second idle
            2004 app/x/w #1 held {f=1 sub/{s=1} trig=1} diff c:[trig]
            3560 app/x/w idle
            5060 second #1 held {sub/{s=1}} diff c:[sub,sub/s] d:[f,sub,sub/s]
            5360 second idle
            end app/x/w: idle; view = disk; reference = disk
            end second: idle; view = disk; reference = disk
            ",
        );
}

/// A second watch of `w` attaches 500 ms into the run, its mask adding `metadata`: a second name
/// made later for `b/g`, outside the tree, moves the file's link count, which that class alone hears,
/// and opens its burst, whose closing read is sent a millisecond before the first watch's exit. `b/g`
/// is saved in the exit's instant, after the drain, so the save is told once the run is over, and
/// that read binds the new file while the first watch's walk is in flight.
#[test]
fn a_file_another_watch_binds_replaced_inside_the_exits_read() {
    writing_one_branch()
        .watch(
            Watch::at("w")
                .named("w2")
                .events(DEFAULT | ClassSet::METADATA)
                .attached(At::fire(1, 500)),
        )
        .at(At::fire(1, 999), Op::link("w/b/g", "g.link"))
        .after_drain(At::fire(1, 2000), Op::write("w/b/g.tmp", 3))
        .after_drain(At::fire(1, 2000), Op::rename("w/b/g.tmp", "w/b/g"))
        .run()
        .pins(
            "
            2 w idle
            2004 w #1 held {a/{f=1} b/{g=1} trig=1} diff c:[trig]
            2506 w2 idle
            5007 w2 #1 held {a/{f=2} b/{g=3} trig=1} diff c:[b/g] d:[b/g]
            5010 w #2 held {a/{f=2} b/{g=3} trig=1} diff c:[b/g] d:[b/g]
            5307 w2 idle
            5310 w idle
            end w: idle; view = disk; reference = disk
            end w2: idle; view = disk; reference = disk
            ",
        );
}

/// `a/f` is renamed `a/g` under the run of a watch at `w/a`, a millisecond before its exit. A watch
/// of `w` has just read `a/f` as it was, and asks for its watch once the rename is told: the name
/// holds nothing. `a/g` is written a millisecond after the exit, before the read after the run: what
/// tells of it is the watch that went with the file, which the ask left standing.
#[test]
fn a_file_renamed_under_the_run_and_asked_for_at_the_name_it_left() {
    Scenario::new()
        .with(Op::mkdir("w"))
        .with(Op::mkdir("w/a"))
        .with(Op::write("w/a/f", 1))
        .watch(Watch::at("w/a").named("inner"))
        .watch(Watch::at("w").named("outer").attached(At::fire(1, 297)))
        .at(1000, Op::write("w/a/trig", 1))
        .at(At::fire(1, 299), Op::rename("w/a/f", "w/a/g"))
        .at(At::exit(1, 1), Op::append("w/a/g", 1))
        .run()
        .pins(
            "
            2 inner idle
            2004 inner #1 held {f=1 trig=1} diff c:[trig]
            3307 inner #2 held {g=2 trig=1} diff d:[f]
            3607 inner idle
            3609 outer #1 held {a/{g=2 trig=1}} diff r:[a/f>a/g]
            3909 outer idle
            end inner: idle; view = disk; reference = disk
            end outer: idle; view = disk; reference = disk
            ",
        );
}

/// A watched file saved by a rename once its command has ended, after the drain of that very instant,
/// and found by a reload's look in it: the run is over by the look, so the save is no part of it,
/// and runs.
#[test]
fn a_file_saved_by_rename_at_the_exit_and_found_by_a_reload() {
    Scenario::new()
        .with(Op::write("f", 1))
        .watch(Watch::at("f"))
        .at(1000, Op::append("f", 1))
        .after_drain(At::fire(1, 300), Op::write("f.new", 5))
        .after_drain(At::fire(1, 300), Op::rename("f.new", "f"))
        .look_again(At::fire(1, 300))
        .run()
        .pins(
            "
            2 idle
            2002 #1 held file=2 diff m:[.]
            2302 idle
            3306 #2 held file=5 diff c:[.] d:[.]
            3606 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// A process the command left behind appends after the exit.
#[test]
fn a_writer_left_behind() {
    [200, 500, 800, 1100]
        .into_iter()
        .fold(triggered(DEFAULT).with(Op::write("w/log", 1)), |scenario, after| {
            scenario.at(At::exit(1, after), Op::append("w/log", 1))
        })
        .at(At::fire(1, 50), Op::write("w/out", 1))
        .run()
        .pins(
            "
            2 idle
            2004 #1 held {a=1 log=1 trig=1} diff c:[trig]
            2306 idle
            4406 #2 held {a=1 log=5 out=1 trig=1} diff m:[log]
            4706 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

#[test]
fn a_writer_left_behind_creates_structure_only() {
    triggered(STRUCTURE)
        .at(At::fire(1, 50), Op::write("w/out", 1))
        .at(At::exit(1, 400), Op::write("w/c1", 1))
        .at(At::exit(1, 800), Op::write("w/c2", 1))
        .at(At::exit(1, 1200), Op::write("w/c3", 1))
        .run()
        .pins(
            "
            2 idle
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
fn a_create_in_a_directory_the_run_made_structure_only() {
    triggered(STRUCTURE)
        .at(At::fire(1, 50), Op::mkdir("w/out"))
        .at(At::fire(1, 60), Op::write("w/out/o1", 1))
        .at(At::exit(1, 1004), Op::write("w/out/x", 1))
        .run()
        .pins(
            "
            2 idle
            2004 #1 held {a=1 trig=1} diff c:[trig]
            2306 idle
            4312 #2 held {a=1 out/{o1=1 x=1} trig=1} diff c:[out/x]
            4614 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

#[test]
fn a_failed_run_then_a_change() {
    triggered(DEFAULT)
        .at(At::fire(1, 50), Op::write("w/out", 1))
        .command(1, Command::default().failed())
        .at(6000, Op::write("w/new", 1))
        .run()
        .pins(
            "
            2 idle
            2004 #1 held {a=1 trig=1} diff c:[trig]
            2306 idle
            7004 #2 held {a=1 new=1 out=1 trig=1} diff c:[new,out,trig]
            7304 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

#[test]
fn a_failed_run_then_a_net_zero_change_structure_only() {
    primed(watch(STRUCTURE))
        .command(1, Command::default().failed())
        .at(7000, Op::write("w/tmp", 1))
        .at(7400, Op::remove("w/tmp"))
        .run()
        .pins(
            "
            2 idle
            2004 #1 held {prime.txt=1} diff c:[prime.txt]
            2306 idle
            8402 #2 held {prime.txt=1} diff c:[prime.txt]
            8704 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// Two watches of one mask at `w`: `trig` at 1000, whose run fails for the first watch alone; at
/// `new`, made at 6000, the first runs `trig` again beside it, and the second runs `new` alone.
#[test]
fn a_run_failing_for_one_of_two_watches_of_one_mask() {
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
            2 one idle
            2 two idle
            2004 one #1 held {trig=1} diff c:[trig]
            2004 two #1 held {trig=1} diff c:[trig]
            2304 one idle
            2304 two idle
            7004 one #2 held {new=1 trig=1} diff c:[new,trig]
            7004 two #2 held {new=1 trig=1} diff c:[new]
            7304 one idle
            7304 two idle
            end one: idle; view = disk; reference = disk
            end two: idle; view = disk; reference = disk
            ",
        );
}

/// The watch runs once at `prime.txt`; at 4000 `w` is replaced by a directory holding `n`, and the
/// run the restored anchor starts fails; `later` is moved in at 9000. `later` is made outside `w`
/// before `prime.txt`'s number is freed, so no file system can hand it that number, which would pair
/// the two as a rename in the third run's diff.
#[test]
fn a_failed_run_on_an_anchor_lost_and_restored() {
    replacing("w", &["n"])
        .into_iter()
        .fold(primed(watch(DEFAULT)).with(Op::write("later", 1)), |s, op| s.at(4000, op))
        .command(2, Command::default().failed())
        .at(9000, Op::rename("later", "w/later"))
        .run()
        .pins(
            "
            2 idle
            2004 #1 held {prime.txt=1} diff c:[prime.txt]
            2304 idle
            5004 #2 held {n=1} diff c:[n] d:[prime.txt]
            5304 idle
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

#[test]
fn the_exits_read_unreadable_to_the_ceiling_structure_only() {
    unreadable_after_the_exit().until(15_000).run().pins(
        "
        2 idle
        2004 #1 held {d/{} prime.txt=1} diff c:[prime.txt]
        2306 idle
        end: idle; disk {d/{} out/{late.txt=1 o1=1} prime.txt=1}; view {d/{} prime.txt=1}; \
        reference {d/{} prime.txt=1}
        ",
    );
}

#[test]
fn the_exits_read_unreadable_then_a_later_change_structure_only() {
    unreadable_after_the_exit()
        .at(At::exit(1, 9000), Op::write("w/later.txt", 1))
        .until(17_000)
        .run()
        .pins(
            "
            2 idle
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

/// The outer watch through the inner's tail.
#[test]
fn an_inner_watchs_tail_under_an_outer() {
    nested(DEFAULT).run().pins(
        "
        2 in idle
        2 w idle
        2004 in #1 held {b=1 trig=1} diff c:[trig]
        2306 in idle
        3108 w #1 held {a=1 in/{b=1 out=1 trig=1}} diff c:[in/out,in/trig]
        3408 w idle
        end w: idle; view = disk; reference = disk
        end in: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn an_inner_watchs_tail_under_an_outer_structure_only() {
    nested(STRUCTURE).run().pins(
        "
        2 in idle
        2 w idle
        2004 in #1 held {b=1 trig=1} diff c:[trig]
        2306 in idle
        3108 w #1 held {a=1 in/{b=1 out=1 trig=1}} diff c:[in/out,in/trig]
        3410 w idle
        end w: idle; view = disk; reference = disk
        end in: idle; view = disk; reference = disk
        ",
    );
}

/// The outer watch through the inner's tail, beside `w2`, an outer watch of its mask: the inner's
/// run holds both back.
#[test]
fn an_inner_watchs_tail_under_two_outers_of_one_mask() {
    nested(DEFAULT).watch(Watch::at("w").named("w2").events(DEFAULT)).run().pins(
        "
        2 in idle
        2 w idle
        2 w2 idle
        2004 in #1 held {b=1 trig=1} diff c:[trig]
        2306 in idle
        3108 w #1 held {a=1 in/{b=1 out=1 trig=1}} diff c:[in/out,in/trig]
        3108 w2 #1 held {a=1 in/{b=1 out=1 trig=1}} diff c:[in/out,in/trig]
        3408 w idle
        3408 w2 idle
        end w: idle; view = disk; reference = disk
        end in: idle; view = disk; reference = disk
        end w2: idle; view = disk; reference = disk
        ",
    );
}

/// `a/tmp` made at exit + 1, in the branch the run wrote, and removed at exit + `removed`.
fn net_zero_around_the_exits_read(removed: u64) -> Scenario {
    writing_one_branch()
        .at(At::exit(1, 1), Op::write("w/a/tmp", 1))
        .at(At::exit(1, removed), Op::remove("w/a/tmp"))
}

/// Removed before the walk's answer.
#[test]
fn a_net_zero_change_straddling_the_exits_read() {
    net_zero_around_the_exits_read(2).run().pins(
        "
        2 idle
        2004 #1 held {a/{f=1} b/{g=1} trig=1} diff c:[trig]
        5008 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// Removed before the walk's read.
#[test]
fn a_net_zero_change_before_the_exits_read() {
    net_zero_around_the_exits_read(1).run().pins(
        "
        2 idle
        2004 #1 held {a/{f=1} b/{g=1} trig=1} diff c:[trig]
        5007 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// The command's last act appends to `d/f` in its exit's instant, after the drain, so the note is
/// stepped after the completion.
#[test]
fn the_commands_last_write_heard_after_its_exit() {
    running_for_two_seconds(watch(DEFAULT).with(Op::mkdir("w/d")).with(Op::write("w/d/f", 1)))
        .after_drain(At::fire(1, 2000), Op::append("w/d/f", 1))
        .run()
        .pins(
            "
        2 idle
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
fn a_write_after_the_exit_into_a_file_the_run_made() {
    watch(DEFAULT)
        .with(Op::write("w/a", 1))
        .at(1000, Op::write("w/trig", 1))
        .at(At::fire(1, 100), Op::write("w/out", 1))
        .at(At::exit(1, 1), Op::append("w/out", 1))
        .run()
        .pins(
            "
            2 idle
            2004 #1 held {a=1 trig=1} diff c:[trig]
            2306 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// The command makes `out/` with `o1`; another program makes `out/x` after the exit walk's read.
#[test]
fn a_create_after_the_exit_in_a_directory_the_run_made_structure_only() {
    watch(STRUCTURE)
        .with(Op::write("w/a", 1))
        .at(1000, Op::write("w/trig", 1))
        .at(At::fire(1, 100), Op::mkdir("w/out"))
        .at(At::fire(1, 100), Op::write("w/out/o1", 1))
        .at(At::exit(1, 2), Op::write("w/out/x", 1))
        .run()
        .pins(
            "
            2 idle
            2004 #1 held {a=1 trig=1} diff c:[trig]
            3310 #2 held {a=1 out/{o1=1 x=1} trig=1} diff c:[out/x]
            3612 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

#[test]
fn a_failed_per_file_run_then_a_change() {
    on(Watch::at("w").per_file().events(DEFAULT))
        .with(Op::write("w/a", 1))
        .at(1000, Op::write("w/trig", 1))
        .at(At::fire(1, 100), Op::write("w/out", 1))
        .command(1, Command::default().failed())
        .at(6000, Op::write("w/new", 1))
        .run()
        .pins(
            "
            2 idle
            2004 #1 held {a=1 trig=1} per-file[trig]
            2306 idle
            7004 #2 held {a=1 new=1 out=1 trig=1} per-file[new,trig]
            7604 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// A per-file run of `a` and `b`, made at 1000, whose command fails for `a`; `c` made at 6000.
#[test]
fn a_per_file_run_failing_for_one_file() {
    on(Watch::at("w").per_file().events(DEFAULT))
        .at(1000, Op::write("w/a", 1))
        .at(1000, Op::write("w/b", 1))
        .command(1, Command::default().failed_for("a"))
        .at(6000, Op::write("w/c", 1))
        .run()
        .pins(
            "
            2 idle
            2004 #1 held {a=1 b=1} per-file[a,b]
            2604 idle
            7004 #2 held {a=1 b=1 c=1} per-file[a,c]
            7604 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// The same in a directory new to the burst: `d/a` and `d/b` made at 1000, the run failing for `d/a`;
/// `c` made at 6000.
#[test]
fn a_per_file_run_failing_for_one_file_of_a_new_directory() {
    on(Watch::at("w").per_file().events(DEFAULT))
        .at(1000, Op::mkdir("w/d"))
        .at(1000, Op::write("w/d/a", 1))
        .at(1000, Op::write("w/d/b", 1))
        .command(1, Command::default().failed_for("d/a"))
        .at(6000, Op::write("w/c", 1))
        .run()
        .pins(
            "
            2 idle
            2004 #1 held {d/{a=1 b=1}} per-file[d/a,d/b]
            2604 idle
            7004 #2 held {c=1 d/{a=1 b=1}} per-file[c,d/a]
            7604 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// `f01` … made every 300 ms from 1000, under a deadline of 4 s.
fn forced(events: ClassSet, count: usize) -> Scenario {
    creates(on(Watch::at("w").events(events).max_settle(4000)), "f", 1000, 300, count)
}

/// `f15`, made while the forced command runs, is the next run's.
#[test]
fn a_forced_fire_the_writer_going_on() {
    forced(DEFAULT, 24).run().pins(
        "
        2 idle
        5002 #1 forced held {f01..f14=1} diff c:[f01..f14]
        8904 #2 held {f01..f24=1} diff c:[f15..f24]
        9204 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn a_forced_fire_the_writer_going_on_structure_only() {
    forced(STRUCTURE, 24).run().pins(
        "
        2 idle
        5002 #1 forced held {f01..f14=1} diff c:[f01..f14]
        8904 #2 held {f01..f24=1} diff c:[f15..f24]
        9206 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// `f15` lands at 5002, after the forced walk's read at 5001: the walk is kept and is the burst's
/// last, and `f15` crosses the fire to the burst its rebase restarts, which runs it.
#[test]
fn an_entry_made_just_after_the_forced_walks_read() {
    forced(DEFAULT, 14).at(5002, Op::write("w/f15", 1)).run().pins(
        "
        2 idle
        5002 #1 forced held {f01..f15=1} view {f01..f14=1} diff c:[f01..f14]
        6306 #2 held {f01..f15=1} diff c:[f15]
        6606 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// `f15` lands at 5002, after the forced walk's read, and the writer goes on every 300 ms to 7402,
/// while the command writes `out` 50 ms into its run.
#[test]
fn an_entry_made_just_after_the_forced_walks_read_the_writer_going_on() {
    forced(DEFAULT, 14)
        .at(5002, Op::write("w/f15", 1))
        .at(At::fire(1, 50), Op::write("w/out", 1))
        .each(5302, 300, (16..=23).map(|i| Op::write(format!("w/f{i}"), 1)))
        .run()
        .pins(
            "
            2 idle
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
fn an_entry_made_just_after_the_forced_walks_read_appended_across_the_exit() {
    forced(DEFAULT, 14)
        .at(5002, Op::write("w/f15", 1))
        .command(1, Command::lasting(2000))
        .at(At::fire(1, 1999), Op::append("w/f15", 1))
        .at(7100, Op::append("w/f15", 1))
        .run()
        .pins(
            "
            2 idle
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
fn an_entry_made_just_after_the_forced_walks_read_appended_by_the_command() {
    forced(DEFAULT, 14)
        .at(5002, Op::write("w/f15", 1))
        .command(1, Command::lasting(2000))
        .at(At::fire(1, 100), Op::append("w/f15", 1))
        .at(At::fire(1, 150), Op::write("w/out", 1))
        .run()
        .pins(
            "
            2 idle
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
fn a_write_between_the_forced_walks_read_and_the_watch() {
    forced(DEFAULT, 14)
        .at(5001, Op::write("w/late", 1))
        .at(At::read("w/late", 1), Op::append("w/late", 1))
        .run()
        .pins(
            "
            2 idle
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
fn an_entry_made_just_after_a_forced_read_of_an_unchanged_tree() {
    on(Watch::at("w").max_settle(4000))
        .every(1000, 4600, 400, &Op::write("w/tmp", 1))
        .every(1200, 4800, 400, &Op::remove("w/tmp"))
        .at(5002, Op::write("w/late", 1))
        .run()
        .pins(
            "
            2 idle
            6006 #1 held {late=1} diff c:[late]
            6306 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// `hung`'s command writes as it dies, 5 ms after its stop: the write is the run's, read by the read
/// after the run's last completion, and the run failed, so its input stays out of the reference.
#[test]
fn the_command_writes_as_it_dies() {
    hung(Watch::at("w"))
        .command(1, Command::default().hung().dying(5))
        .at(At::fire(1, 8003), Op::write("w/late", 1))
        .run()
        .pins(
            "
            2 idle
            1504 #1 held {a=1 trig=1} diff c:[trig]
            9511 idle
            end: idle; disk {a=1 late=1 trig=1}; view = disk; reference {a=1}
            ",
        );
}
