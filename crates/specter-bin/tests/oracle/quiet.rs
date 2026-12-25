//! What a quiet window may be read as.

use super::{DEFAULT, STRUCTURE, on, per_volume, primed, watch};
use specter_bin::testkit::world::{At, Op, Scenario, Watch};
use specter_core::ClassSet;

#[test]
fn a_file_created_whole() {
    watch(DEFAULT).at(1000, Op::write("w/new.txt", 11)).run().pins(
        "
        2 idle
        2004 #1 held {new.txt=11} diff c:[new.txt]
        2304 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn an_atomic_save() {
    watch(DEFAULT)
        .with(Op::write("w/target.txt", 10))
        .at(1000, Op::write("w/target.txt.tmp", 16))
        .at(1001, Op::rename("w/target.txt.tmp", "w/target.txt"))
        .run()
        .pins(
            "
            2 idle
            2004 #1 held {target.txt=16} diff c:[target.txt] d:[target.txt]
            2304 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// An archive unpacked progressively: `pkg/`, then 30 directories of ten 100-byte files, an entry
/// every 15 ms.
#[test]
fn an_archive_unpacked_progressively() {
    let entries = (0..30).flat_map(|index| {
        std::iter::once(Op::mkdir(format!("w/pkg/d{index:02}")))
            .chain((0..10).map(move |f| Op::write(format!("w/pkg/d{index:02}/f{f:02}"), 100)))
    });
    watch(DEFAULT).at(1000, Op::mkdir("w/pkg")).each(1015, 15, entries).run().pins(
        "
        2 idle
        6960 #1 held {pkg/{d00..d29/{f00..f09=100}}} diff c:[pkg,\
        pkg/d00,pkg/d00/f00..pkg/d00/f09,pkg/d01,pkg/d01/f00..pkg/d01/f09,\
        pkg/d02,pkg/d02/f00..pkg/d02/f09,pkg/d03,pkg/d03/f00..pkg/d03/f09,\
        pkg/d04,pkg/d04/f00..pkg/d04/f09,pkg/d05,pkg/d05/f00..pkg/d05/f09,\
        pkg/d06,pkg/d06/f00..pkg/d06/f09,pkg/d07,pkg/d07/f00..pkg/d07/f09,\
        pkg/d08,pkg/d08/f00..pkg/d08/f09,pkg/d09,pkg/d09/f00..pkg/d09/f09,\
        pkg/d10,pkg/d10/f00..pkg/d10/f09,pkg/d11,pkg/d11/f00..pkg/d11/f09,\
        pkg/d12,pkg/d12/f00..pkg/d12/f09,pkg/d13,pkg/d13/f00..pkg/d13/f09,\
        pkg/d14,pkg/d14/f00..pkg/d14/f09,pkg/d15,pkg/d15/f00..pkg/d15/f09,\
        pkg/d16,pkg/d16/f00..pkg/d16/f09,pkg/d17,pkg/d17/f00..pkg/d17/f09,\
        pkg/d18,pkg/d18/f00..pkg/d18/f09,pkg/d19,pkg/d19/f00..pkg/d19/f09,\
        pkg/d20,pkg/d20/f00..pkg/d20/f09,pkg/d21,pkg/d21/f00..pkg/d21/f09,\
        pkg/d22,pkg/d22/f00..pkg/d22/f09,pkg/d23,pkg/d23/f00..pkg/d23/f09,\
        pkg/d24,pkg/d24/f00..pkg/d24/f09,pkg/d25,pkg/d25/f00..pkg/d25/f09,\
        pkg/d26,pkg/d26/f00..pkg/d26/f09,pkg/d27,pkg/d27/f00..pkg/d27/f09,\
        pkg/d28,pkg/d28/f00..pkg/d28/f09,pkg/d29,pkg/d29/f00..pkg/d29/f09]
        7260 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// Three thousand files into one directory, one every 1.2 ms.
#[test]
fn three_thousand_files_into_one_directory() {
    (0..3000_u64)
        .fold(watch(DEFAULT).with(Op::mkdir("w/flat")), |scenario, index| {
            scenario.at(1000 + index * 6 / 5, Op::write(format!("w/flat/f{index:04}"), 1))
        })
        .run()
        .pins(
            "
            2 idle
            5616 #1 held {flat/{f0000..f2999=1}} diff c:[flat/f0000..flat/f2999]
            5916 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// Fifty watched files, each appended forty times, a round every 50 ms.
#[test]
fn a_storm_on_watched_files() {
    let files = (0..50).fold(watch(DEFAULT), |s, i| s.with(Op::write(format!("w/s{i:02}.log"), 0)));
    (0..40_u64)
        .flat_map(|round| (0..50).map(move |i| (1000 + 50 * round, i)))
        .fold(files, |s, (t, i)| s.at(t, Op::append(format!("w/s{i:02}.log"), 1)))
        .run()
        .pins(
            "
            2 idle
            3952 #1 held {s00.log..s49.log=40} diff m:[s00.log..s49.log]
            4252 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// `sub/wo.log` may not be opened (mode 0200), so its watch is refused at the Seed.
#[test]
fn a_file_whose_watch_was_refused_written_for_three_seconds() {
    watch(DEFAULT)
        .with(Op::mkdir("w/sub"))
        .with(Op::write("w/sub/wo.log", 1))
        .with(Op::chmod("w/sub/wo.log", 0o200))
        .with(Op::write("w/top.txt", 1))
        .at(1300, Op::append("w/top.txt", 1))
        .every(1000, 3800, 200, &Op::append("w/sub/wo.log", 1))
        .run()
        .pins(
            "
            2 idle
            5308 #1 held {sub/{wo.log=16} top.txt=2} diff m:[sub/wo.log,top.txt]
            5610 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

#[test]
fn a_created_file_whose_watch_is_refused() {
    watch(DEFAULT)
        .at(1000, Op::write("w/ro", 1))
        .at(1000, Op::chmod("w/ro", 0o200))
        .every(1200, 4000, 200, &Op::append("w/ro", 1))
        .run()
        .pins(
            "
            2 idle
            5010 #1 held {ro=16} diff c:[ro]
            5312 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

#[test]
fn a_temporary_renamed_over_a_watched_file_then_written() {
    watch(DEFAULT)
        .with(Op::write("w/t", 1))
        .at(1000, Op::write("w/tmp", 1))
        .at(1100, Op::rename("w/tmp", "w/t"))
        .every(1300, 2700, 200, &Op::append("w/t", 1))
        .run()
        .pins(
            "
            2 idle
            3702 #1 held {t=9} diff c:[t] d:[t]
            4002 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// One byte appended after the first walk that lists `new.bin` read it, before its answer binds the
/// watch.
fn written_between_the_read_and_the_watch(events: ClassSet) -> Scenario {
    watch(events)
        .at(1000, Op::write("w/new.bin", 1))
        .at(At::read("w/new.bin", 1), Op::append("w/new.bin", 1))
}

#[test]
fn a_write_between_the_walks_read_and_the_watch() {
    written_between_the_read_and_the_watch(DEFAULT).run().pins(
        "
        2 idle
        2004 #1 held {new.bin=2} diff c:[new.bin]
        2304 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn a_write_between_the_walks_read_and_the_watch_structure_only() {
    written_between_the_read_and_the_watch(STRUCTURE).run().pins(
        "
        2 idle
        3006 #1 held {new.bin=2} diff c:[new.bin]
        3308 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// A file the cold Seed reads, appended before its answer binds the file's watch.
#[test]
fn a_write_between_a_cold_seeds_read_and_the_watch() {
    watch(DEFAULT)
        .with(Op::write("w/f", 1))
        .at(At::read("w/f", 1), Op::append("w/f", 1))
        .until(4000)
        .run()
        .pins(
            "
            1004 #1 held {f=2} diff m:[f]
            1304 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// A second entry two milliseconds after the first, as the first's look reads: its own look waits
/// the rest the first bought, twenty times what it cost, and the read a `settle` after it concludes.
#[test]
fn a_second_entry_inside_the_first_window() {
    watch(DEFAULT)
        .with(Op::write("w/a", 1))
        .at(1000, Op::write("w/x", 1))
        .at(1002, Op::write("w/y", 1))
        .run()
        .pins(
            "
            2 idle
            2046 #1 held {a=1 x=1 y=1} diff c:[x,y]
            2346 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// An `O_TRUNC` open with no write.
#[test]
fn a_truncation_alone() {
    watch(DEFAULT).with(Op::write("w/a.txt", 13)).at(1000, Op::truncate("w/a.txt")).run().pins(
        "
        2 idle
        2002 #1 held {a.txt=0} diff m:[a.txt]
        2302 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// `s1/a` moved to `s2/a` at 1000, then appended to three times from 3500.
fn moved_across_directories(scenario: Scenario) -> Scenario {
    scenario
        .with(Op::mkdir("w/s1"))
        .with(Op::mkdir("w/s2"))
        .with(Op::write("w/s1/a", 1))
        .at(1000, Op::rename("w/s1/a", "w/s2/a"))
        .each(3500, 200, (0..3).map(|_| Op::append("w/s2/a", 1)))
}

#[test]
fn a_move_across_directories_content_only() {
    moved_across_directories(watch(ClassSet::CONTENT)).run().pins(
        "
        2 idle
        3004 #1 held {s1/{} s2/{a=1}} diff r:[s1/a>s2/a]
        3306 idle
        4902 #2 held {s1/{} s2/{a=4}} diff m:[s2/a]
        5204 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// A per-file watch under its default mask.
#[test]
fn a_move_across_directories_per_file() {
    moved_across_directories(on(Watch::at("w").per_file())).run().pins(
        "
        2 idle
        2002 #1 held {s1/{} s2/{a=1}} per-file[s2/a]
        2302 idle
        4902 #2 held {s1/{} s2/{a=4}} per-file[s2/a]
        5202 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// The masks a regular file holds a watch under, by what they hold beside `structure`.
#[derive(Clone, Copy)]
enum Mask {
    Content,
    Metadata,
    Both,
}

/// `f.txt`, four bytes; the watch runs once and has fired, and rests by 4400 under every mask; at
/// 6000, `op` on `f.txt`.
fn after_a_run(mask: Mask, op: Op) -> Scenario {
    let held = match mask {
        Mask::Content => ClassSet::CONTENT,
        Mask::Metadata => ClassSet::METADATA,
        Mask::Both => ClassSet::CONTENT | ClassSet::METADATA,
    };
    primed(watch(ClassSet::STRUCTURE | held))
        .with(Op::write("w/f.txt", 4))
        .at(6000, op)
        .until(10_000)
}

#[test]
fn a_touch_of_a_watched_file_under_content() {
    after_a_run(Mask::Content, Op::touch("w/f.txt")).run().pins(
        "
        2 idle
        2004 #1 held {f.txt=4 prime.txt=1} diff c:[prime.txt]
        2304 idle
        7002 #2 held {f.txt=4 prime.txt=1} diff m:[f.txt]
        7302 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn a_touch_of_a_watched_file_under_metadata() {
    after_a_run(Mask::Metadata, Op::touch("w/f.txt")).run().pins(
        "
        2 idle
        2004 #1 held {f.txt=4 prime.txt=1} diff c:[prime.txt]
        2306 idle
        7002 #2 held {f.txt=4 prime.txt=1} diff m:[f.txt]
        7304 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn a_touch_of_a_watched_file_under_content_and_metadata() {
    after_a_run(Mask::Both, Op::touch("w/f.txt")).run().pins(
        "
        2 idle
        2004 #1 held {f.txt=4 prime.txt=1} diff c:[prime.txt]
        2304 idle
        7002 #2 held {f.txt=4 prime.txt=1} diff m:[f.txt]
        7302 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn a_chmod_of_a_watched_file_under_content() {
    after_a_run(Mask::Content, Op::chmod("w/f.txt", 0o600)).run().pins(
        "
        2 idle
        2004 #1 held {f.txt=4 prime.txt=1} diff c:[prime.txt]
        2304 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn a_chmod_of_a_watched_file_under_metadata() {
    after_a_run(Mask::Metadata, Op::chmod("w/f.txt", 0o600)).run().pins(
        "
        2 idle
        2004 #1 held {f.txt=4 prime.txt=1} diff c:[prime.txt]
        2306 idle
        7002 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn a_chmod_of_a_watched_file_under_content_and_metadata() {
    after_a_run(Mask::Both, Op::chmod("w/f.txt", 0o600)).run().pins(
        "
        2 idle
        2004 #1 held {f.txt=4 prime.txt=1} diff c:[prime.txt]
        2304 idle
        7002 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn a_mapping_of_a_watched_file_under_content() {
    after_a_run(Mask::Content, Op::map_read("w/f.txt")).run().pins(
        "
        2 idle
        2004 #1 held {f.txt=4 prime.txt=1} diff c:[prime.txt]
        2304 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn a_mapping_of_a_watched_file_under_metadata() {
    after_a_run(Mask::Metadata, Op::map_read("w/f.txt")).run().pins(
        "
        2 idle
        2004 #1 held {f.txt=4 prime.txt=1} diff c:[prime.txt]
        2306 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn a_mapping_of_a_watched_file_under_content_and_metadata() {
    after_a_run(Mask::Both, Op::map_read("w/f.txt")).run().pins(
        "
        2 idle
        2004 #1 held {f.txt=4 prime.txt=1} diff c:[prime.txt]
        2304 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// A write through a shared mapping, a change no `write(2)` makes; a read through one makes none.
#[test]
fn a_write_through_a_mapping_of_a_watched_file_under_content() {
    after_a_run(Mask::Content, Op::map_write("w/f.txt")).run().pins(per_volume(
        "
        2 idle
        2004 #1 held {f.txt=4 prime.txt=1} diff c:[prime.txt]
        2304 idle
        7002 #2 held {f.txt=4 prime.txt=1} diff m:[f.txt]
        7302 idle
        end: idle; view = disk; reference = disk
        ",
        "
        2 idle
        2004 #1 held {f.txt=4 prime.txt=1} diff c:[prime.txt]
        2304 idle
        end: idle; disk {f.txt=4 prime.txt=1}; view ~ disk; reference ~ disk
        ",
    ));
}

/// A second name made for a watched file at 6000, and removed at 8000.
#[test]
fn a_second_link_made_and_removed() {
    after_a_run(Mask::Content, Op::link("w/f.txt", "w/f2"))
        .at(8000, Op::remove("w/f2"))
        .until(12_000)
        .run()
        .pins(
            "
            2 idle
            2004 #1 held {f.txt=4 prime.txt=1} diff c:[prime.txt]
            2304 idle
            7004 #2 held {f.txt=4 f2=4 prime.txt=1} diff c:[f2]
            7304 idle
            9002 #3 held {f.txt=4 prime.txt=1} diff d:[f2]
            9302 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// A watch named at `f.txt`, which runs once at its append at 1000 and has fired; a second name made
/// for the file at 6000, and removed at 8000.
#[test]
fn a_second_link_of_a_watched_file_made_and_removed() {
    Scenario::new()
        .with(Op::write("f.txt", 4))
        .watch(Watch::at("f.txt"))
        .at(1000, Op::append("f.txt", 1))
        .at(6000, Op::link("f.txt", "f2"))
        .at(8000, Op::remove("f2"))
        .until(12_000)
        .run()
        .pins(
            "
            2 idle
            2002 #1 held file=5 diff m:[.]
            2302 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// Two watches, each named at one name of one file, which is appended through the first name at 1000
/// and through the second at 4000.
#[test]
fn two_watches_each_at_a_name_of_one_file() {
    Scenario::new()
        .with(Op::write("f.txt", 4))
        .with(Op::link("f.txt", "f2"))
        .watch(Watch::at("f.txt"))
        .watch(Watch::at("f2"))
        .at(1000, Op::append("f.txt", 1))
        .at(4000, Op::append("f2", 1))
        .until(7000)
        .run()
        .pins(
            "
            2 f.txt idle
            2 f2 idle
            2002 f.txt #1 held file=5 diff m:[.]
            2002 f2 #1 held file=5 diff m:[.]
            2302 f.txt idle
            2302 f2 idle
            5002 f.txt #2 held file=6 diff m:[.]
            5002 f2 #2 held file=6 diff m:[.]
            5302 f.txt idle
            5302 f2 idle
            end f.txt: idle; view = disk; reference = disk
            end f2: idle; view = disk; reference = disk
            ",
        );
}

#[test]
fn a_chmod_of_the_watched_directory_under_metadata() {
    after_a_run(Mask::Metadata, Op::chmod("w", 0o700)).run().pins(
        "
        2 idle
        2004 #1 held {f.txt=4 prime.txt=1} diff c:[prime.txt]
        2306 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// `app.log` rotated at 3500 — renamed away, and a new file made at its name — then appended five
/// times from 7000; a control append at 1000. Every watch settles in 500 ms.
fn rotated(watches: impl IntoIterator<Item = Watch>) -> Scenario {
    watches
        .into_iter()
        .fold(
            Scenario::new().with(Op::mkdir("w")).with(Op::write("w/app.log", 10)),
            Scenario::watch,
        )
        .at(1000, Op::append("w/app.log", 1))
        .at(3500, Op::rename("w/app.log", "w/app.log.1"))
        .at(3500, Op::write("w/app.log", 3))
        .each(7000, 300, (0..5).map(|_| Op::append("w/app.log", 1)))
        .until(12_000)
}

/// The control: the rotated name under one watch.
#[test]
fn a_rotated_log_under_one_watch() {
    rotated([Watch::at("w").settle(500)]).run().pins(
        "
        2 idle
        1502 #1 held {app.log=11} diff m:[app.log]
        1802 idle
        4004 #2 held {app.log=3 app.log.1=11} diff c:[app.log] r:[app.log>app.log.1]
        4304 idle
        8702 #3 held {app.log=8 app.log.1=11} diff m:[app.log]
        9002 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn a_rotated_log_under_two_watches_of_two_masks() {
    rotated([Watch::at("w").settle(500), Watch::at("w").named("per").per_file().settle(500)])
        .run()
        .pins(
            "
            2 per idle
            2 w idle
            1502 per #1 held {app.log=11} per-file[app.log]
            1502 w #1 held {app.log=11} diff m:[app.log]
            1802 per idle
            1802 w idle
            4004 per #2 held {app.log=3 app.log.1=11} per-file[app.log,app.log.1]
            4004 w #2 held {app.log=3 app.log.1=11} diff c:[app.log] r:[app.log>app.log.1]
            4304 w idle
            4604 per idle
            8702 per #3 held {app.log=8 app.log.1=11} per-file[app.log]
            8702 w #3 held {app.log=8 app.log.1=11} diff m:[app.log]
            9002 per idle
            9002 w idle
            end w: idle; view = disk; reference = disk
            end per: idle; view = disk; reference = disk
            ",
        );
}

#[test]
fn a_rotated_log_under_two_watches_of_one_mask() {
    rotated([Watch::at("w").settle(500), Watch::at("w").named("w2").settle(500)]).run().pins(
        "
        2 w idle
        2 w2 idle
        1502 w #1 held {app.log=11} diff m:[app.log]
        1502 w2 #1 held {app.log=11} diff m:[app.log]
        1802 w idle
        1802 w2 idle
        4004 w #2 held {app.log=3 app.log.1=11} diff c:[app.log] r:[app.log>app.log.1]
        4004 w2 #2 held {app.log=3 app.log.1=11} diff c:[app.log] r:[app.log>app.log.1]
        4304 w idle
        4304 w2 idle
        8702 w #3 held {app.log=8 app.log.1=11} diff m:[app.log]
        8702 w2 #3 held {app.log=8 app.log.1=11} diff m:[app.log]
        9002 w idle
        9002 w2 idle
        end w: idle; view = disk; reference = disk
        end w2: idle; view = disk; reference = disk
        ",
    );
}

/// `app.log` renamed away at 1000 while its writer goes on, a byte every 200 ms to 3000.
fn renamed_while_written(scenario: Scenario) -> Scenario {
    scenario.with(Op::write("w/app.log", 1)).at(1000, Op::rename("w/app.log", "w/app.log.1")).every(
        1200,
        3000,
        200,
        &Op::append("w/app.log.1", 1),
    )
}

#[test]
fn a_renamed_log_whose_writer_goes_on() {
    renamed_while_written(watch(DEFAULT)).run().pins(
        "
        2 idle
        4002 #1 held {app.log.1=11} diff r:[app.log>app.log.1]
        4302 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn a_renamed_log_whose_writer_goes_on_under_two_watches() {
    renamed_while_written(watch(DEFAULT).watch(Watch::at("w").named("w2"))).run().pins(
        "
        2 w idle
        2 w2 idle
        4002 w #1 held {app.log.1=11} diff r:[app.log>app.log.1]
        4002 w2 #1 held {app.log.1=11} diff r:[app.log>app.log.1]
        4302 w idle
        4302 w2 idle
        end w: idle; view = disk; reference = disk
        end w2: idle; view = disk; reference = disk
        ",
    );
}

/// A second watch at `w`, `late`, attaches at 1000; the rename lands after the drain of the instant
/// its cold Seed's answer is stepped in, so its read predates the rename.
#[test]
fn a_renamed_log_whose_writer_goes_on_beside_a_watch_whose_read_predates_it() {
    watch(DEFAULT)
        .watch(Watch::at("w").named("late").attached(1000))
        .with(Op::write("w/app.log", 1))
        .after_drain(At::read_by("late", "w/app.log", 1), Op::rename("w/app.log", "w/app.log.1"))
        .every(1200, 3000, 200, &Op::append("w/app.log.1", 1))
        .run()
        .pins(
            "
            2 w idle
            4002 w #1 held {app.log.1=11} diff r:[app.log>app.log.1]
            4002 late #1 held {app.log.1=11} diff r:[app.log>app.log.1]
            4302 w idle
            4302 late idle
            end w: idle; view = disk; reference = disk
            end late: idle; view = disk; reference = disk
            ",
        );
}

/// `f` renamed away at 1000 and back at 1500, then appended at 5000: the commit that still shows it
/// asks for its watch again, which still stands on it.
fn renamed_away_and_back(scenario: Scenario) -> Scenario {
    scenario
        .with(Op::write("w/f", 1))
        .at(1000, Op::rename("w/f", "w/g"))
        .at(1500, Op::rename("w/g", "w/f"))
        .at(5000, Op::append("w/f", 1))
        .until(9000)
}

#[test]
fn a_watched_file_renamed_away_and_back() {
    renamed_away_and_back(watch(DEFAULT)).run().pins(
        "
        2 idle
        2502 idle
        6002 #1 held {f=2} diff m:[f]
        6302 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn a_watched_file_renamed_away_and_back_per_file() {
    renamed_away_and_back(on(Watch::at("w").per_file())).run().pins(
        "
        2 idle
        2502 idle
        6002 #1 held {f=2} per-file[f]
        6302 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// `f` removed at 1000 and made again at `again`, then appended at 5000, under a per-file watch.
/// Where the file system hands the freed inode number back, as ext4 does, the new file is the view's
/// own entry modified, and only the commit's ask for its departed slot watches it again.
fn file_made_again(again: u64) -> Scenario {
    on(Watch::at("w").per_file())
        .with(Op::write("w/f", 1))
        .at(1000, Op::remove("w/f"))
        .at(again, Op::write("w/f", 2))
        .at(5000, Op::append("w/f", 1))
        .until(9000)
}

#[test]
fn a_watched_file_made_again_at_once_per_file() {
    file_made_again(1000).run().pins(
        "
        2 idle
        2004 #1 held {f=2} per-file[f]
        2304 idle
        6002 #2 held {f=3} per-file[f]
        6302 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn a_watched_file_made_again_in_two_drains_per_file() {
    file_made_again(1500).run().pins(
        "
        2 idle
        2504 #1 held {f=2} per-file[f]
        2804 idle
        6002 #2 held {f=3} per-file[f]
        6302 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// `d` removed at 1000 and made again at `again`, then a file made in it at 5000, under a per-file
/// watch that hears arrivals. An empty directory made again under its freed number answers at the
/// view's own hash: no first-seen entry reopens the window there.
fn directory_made_again(again: u64) -> Scenario {
    on(Watch::at("w").per_file().events(DEFAULT))
        .with(Op::mkdir("w/d"))
        .at(1000, Op::remove_all("w/d"))
        .at(again, Op::mkdir("w/d"))
        .at(5000, Op::write("w/d/x", 1))
        .until(9000)
}

/// Where `d` is made again under its freed number, the look's commit shows nothing at `d` and the
/// burst rests a walk sooner than where `d` is first seen. On a file system that hands the number
/// back (ext4), whether `d` takes it is not the test's to say: another test's allocation between
/// the removal and the making can take it first.
#[test]
fn a_watched_directory_made_again_at_once_per_file() {
    let answer = directory_made_again(1000).run();
    let rest = match answer.to_string().lines().nth(1) {
        Some("2002 idle") if hands_a_freed_number_back() => "2002 idle",
        _ => "2004 idle",
    };
    let pin = [
        "2 idle",
        rest,
        "6004 #1 held {d/{x=1}} per-file[d/x]",
        "6304 idle",
        "end: idle; view = disk; reference = disk",
    ];
    answer.pins(&pin.join("\n"));
}

/// Whether the file system the world roots at hands a freed inode number back to a directory made
/// again at once in the same parent, as [`directory_made_again`] does it: in any of 16 tries, since
/// one try can lose the number to another test's allocation.
fn hands_a_freed_number_back() -> bool {
    use std::os::unix::fs::MetadataExt;
    let parent = tempfile::tempdir().expect("a scratch directory beside the world's root");
    let d = parent.path().join("d");
    let made = || {
        std::fs::create_dir(&d).expect("made");
        let number = std::fs::metadata(&d).expect("read").ino();
        std::fs::remove_dir(&d).expect("removed");
        number
    };
    (0..16).any(|_| made() == made())
}

#[test]
fn a_watched_directory_made_again_in_two_drains_per_file() {
    directory_made_again(1500).run().pins(
        "
        2 idle
        2504 idle
        6004 #1 held {d/{x=1}} per-file[d/x]
        6304 idle
        end: idle; view = disk; reference = disk
        ",
    );
}
