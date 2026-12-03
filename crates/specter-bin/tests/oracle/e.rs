//! E: what a quiet window may be read as.

use super::{DEFAULT, STRUCTURE, on, per_watcher, primed, w};
use specter_bin::testkit::world::{At, Op, Scenario, Watch};
use specter_core::ClassSet;

#[test]
fn e04_a_file_created_whole() {
    w(DEFAULT).at(1000, Op::write("w/new.txt", 11)).run().pins(
        "
        4 idle
        2004 #1 held {new.txt=11} diff c:[new.txt]
        2304 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn e04_an_atomic_save() {
    w(DEFAULT)
        .with(Op::write("w/target.txt", 10))
        .at(1000, Op::write("w/target.txt.tmp", 16))
        .at(1001, Op::rename("w/target.txt.tmp", "w/target.txt"))
        .run()
        .pins(
            "
            4 idle
            2004 #1 held {target.txt=16} diff c:[target.txt] d:[target.txt]
            2304 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// An archive unpacked progressively: `pkg/`, then 30 directories of ten 100-byte files, an entry
/// every 15 ms.
#[test]
fn e05_an_archive_unpacked_progressively() {
    let entries = (0..30).flat_map(|d| {
        std::iter::once(Op::mkdir(format!("w/pkg/d{d:02}")))
            .chain((0..10).map(move |f| Op::write(format!("w/pkg/d{d:02}/f{f:02}"), 100)))
    });
    w(DEFAULT).at(1000, Op::mkdir("w/pkg")).each(1015, 15, entries).run().pins(
        "
        4 idle
        6960 #1 held {pkg/{d00..d29/{f00..f09=100}}} diff c:[pkg,pkg/d00,pkg/d00/f00..pkg/d00/f09,pkg/d01,pkg/d01/f00..pkg/d01/f09,pkg/d02,pkg/d02/f00..pkg/d02/f09,pkg/d03,pkg/d03/f00..pkg/d03/f09,pkg/d04,pkg/d04/f00..pkg/d04/f09,pkg/d05,pkg/d05/f00..pkg/d05/f09,pkg/d06,pkg/d06/f00..pkg/d06/f09,pkg/d07,pkg/d07/f00..pkg/d07/f09,pkg/d08,pkg/d08/f00..pkg/d08/f09,pkg/d09,pkg/d09/f00..pkg/d09/f09,pkg/d10,pkg/d10/f00..pkg/d10/f09,pkg/d11,pkg/d11/f00..pkg/d11/f09,pkg/d12,pkg/d12/f00..pkg/d12/f09,pkg/d13,pkg/d13/f00..pkg/d13/f09,pkg/d14,pkg/d14/f00..pkg/d14/f09,pkg/d15,pkg/d15/f00..pkg/d15/f09,pkg/d16,pkg/d16/f00..pkg/d16/f09,pkg/d17,pkg/d17/f00..pkg/d17/f09,pkg/d18,pkg/d18/f00..pkg/d18/f09,pkg/d19,pkg/d19/f00..pkg/d19/f09,pkg/d20,pkg/d20/f00..pkg/d20/f09,pkg/d21,pkg/d21/f00..pkg/d21/f09,pkg/d22,pkg/d22/f00..pkg/d22/f09,pkg/d23,pkg/d23/f00..pkg/d23/f09,pkg/d24,pkg/d24/f00..pkg/d24/f09,pkg/d25,pkg/d25/f00..pkg/d25/f09,pkg/d26,pkg/d26/f00..pkg/d26/f09,pkg/d27,pkg/d27/f00..pkg/d27/f09,pkg/d28,pkg/d28/f00..pkg/d28/f09,pkg/d29,pkg/d29/f00..pkg/d29/f09]
        7260 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// Three thousand files into one directory, one every 1.2 ms.
#[test]
fn e06_three_thousand_files_into_one_directory() {
    (0..3000_u64)
        .fold(w(DEFAULT).with(Op::mkdir("w/flat")), |s, i| {
            s.at(1000 + i * 6 / 5, Op::write(format!("w/flat/f{i:04}"), 1))
        })
        .run()
        .pins(
            "
            4 idle
            5616 #1 held {flat/{f0000..f2999=1}} diff c:[flat/f0000..flat/f2999]
            5916 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// Fifty watched files, each appended forty times, a round every 50 ms.
#[test]
fn e07_a_storm_on_watched_files() {
    let files = (0..50).fold(w(DEFAULT), |s, i| s.with(Op::write(format!("w/s{i:02}.log"), 0)));
    (0..40_u64)
        .flat_map(|round| (0..50).map(move |i| (1000 + 50 * round, i)))
        .fold(files, |s, (t, i)| s.at(t, Op::append(format!("w/s{i:02}.log"), 1)))
        .run()
        .pins(
            "
            4 idle
            3952 #1 held {s00.log..s49.log=40} diff m:[s00.log..s49.log]
            4252 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// `sub/wo.log` may not be opened (mode 0200), so its watch is refused at the Seed.
#[test]
fn e08_a_file_whose_watch_was_refused_written_for_three_seconds() {
    w(DEFAULT)
        .with(Op::mkdir("w/sub"))
        .with(Op::write("w/sub/wo.log", 1))
        .with(Op::chmod("w/sub/wo.log", 0o200))
        .with(Op::write("w/top.txt", 1))
        .at(1300, Op::append("w/top.txt", 1))
        .every(1000, 3800, 200, &Op::append("w/sub/wo.log", 1))
        .run()
        .pins(
            "
            4 idle
            5308 #1 held {sub/{wo.log=16} top.txt=2} diff m:[sub/wo.log,top.txt]
            5610 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

#[test]
fn e09_a_created_file_whose_watch_is_refused() {
    w(DEFAULT)
        .at(1000, Op::write("w/ro", 1))
        .at(1000, Op::chmod("w/ro", 0o200))
        .every(1200, 4000, 200, &Op::append("w/ro", 1))
        .run()
        .pins(
            "
            4 idle
            5010 #1 held {ro=16} diff c:[ro]
            5312 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

#[test]
fn e10_a_temporary_renamed_over_a_watched_file_then_written() {
    w(DEFAULT)
        .with(Op::write("w/t", 1))
        .at(1000, Op::write("w/tmp", 1))
        .at(1100, Op::rename("w/tmp", "w/t"))
        .every(1300, 2700, 200, &Op::append("w/t", 1))
        .run()
        .pins(
            "
            4 idle
            3702 #1 held {t=9} diff c:[t] d:[t]
            4002 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// One byte appended after the first walk that lists `new.bin` read it, before its answer binds the
/// watch.
fn written_between_the_read_and_the_watch(events: ClassSet) -> Scenario {
    w(events)
        .at(1000, Op::write("w/new.bin", 1))
        .at(At::read("w/new.bin", 1), Op::append("w/new.bin", 1))
}

#[test]
fn e11_a_write_between_the_walks_read_and_the_watch() {
    written_between_the_read_and_the_watch(DEFAULT).run().pins(
        "
        4 idle
        2004 #1 held {new.bin=2} diff c:[new.bin]
        2304 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

#[test]
fn e11_a_write_between_the_walks_read_and_the_watch_structure_only() {
    written_between_the_read_and_the_watch(STRUCTURE).run().pins(
        "
        4 idle
        3006 #1 held {new.bin=2} diff c:[new.bin]
        3308 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// E11's pin: a file the cold Seed reads, appended before its answer binds the file's watch.
#[test]
fn e11_a_write_between_a_cold_seeds_read_and_the_watch() {
    w(DEFAULT)
        .with(Op::write("w/f", 1))
        .at(At::read("w/f", 1), Op::append("w/f", 1))
        .until(4000)
        .run()
        .pins(
            "
            1006 #1 held {f=2} diff m:[f]
            1306 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// A second entry two milliseconds after the first, as the first's look reads: its own look waits
/// the rest the first bought, twenty times what it cost, and the read a `settle` after it concludes.
#[test]
fn e14_a_second_entry_inside_the_first_window() {
    w(DEFAULT)
        .with(Op::write("w/a", 1))
        .at(1000, Op::write("w/x", 1))
        .at(1002, Op::write("w/y", 1))
        .run()
        .pins(
            "
            4 idle
            2046 #1 held {a=1 x=1 y=1} diff c:[x,y]
            2346 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// An `O_TRUNC` open with no write.
#[test]
fn e15_a_truncation_alone() {
    w(DEFAULT).with(Op::write("w/a.txt", 13)).at(1000, Op::truncate("w/a.txt")).run().pins(
        "
        4 idle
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
fn e16_a_move_across_directories_content_only() {
    moved_across_directories(w(ClassSet::CONTENT)).run().pins(
        "
        4 idle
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
fn e16_a_move_across_directories_per_file() {
    moved_across_directories(on(Watch::at("w").per_file())).run().pins(
        "
        4 idle
        2002 #1 held {s1/{} s2/{a=1}} per-file[s2/a]
        2302 idle
        4902 #2 held {s1/{} s2/{a=4}} per-file[s2/a]
        5202 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// A FIFO in the tree, its traffic beside an append that opens a burst.
#[test]
fn e17_a_fifos_traffic_beside_a_change() {
    w(DEFAULT)
        .with(Op::fifo("w/p"))
        .with(Op::write("w/a", 1))
        .at(1000, Op::traffic("w/p", 3))
        .at(1000, Op::append("w/a", 1))
        .run()
        .pins(
            "
            4 idle
            2002 #1 held {a=2 p(special)} diff m:[a]
            2302 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// E17's anchor: a watch named at a FIFO waits for a file or a directory at its name.
#[test]
fn e17_a_watch_named_at_a_fifo() {
    Scenario::new().with(Op::fifo("p")).watch(Watch::at("p")).until(3000).run().pins(
        "
        end: pending; view unset; reference unset
        ",
    );
}

/// E17's anchor, then a regular file renamed over the FIFO, the one call that can replace it: the
/// file appears at the name the watch waits on, and runs it.
#[test]
fn e17_a_file_renamed_over_a_watched_fifo() {
    Scenario::new()
        .with(Op::fifo("p"))
        .with(Op::mkdir("d"))
        .with(Op::write("d/new", 1))
        .watch(Watch::at("p"))
        .at(1000, Op::rename("d/new", "p"))
        .until(4000)
        .run()
        .pins(
            "
            2006 #1 held file=1 diff c:[.]
            2306 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// A watch named at a file the daemon may not read, named twice: `q` joins `p`'s Profile in the
/// millisecond `p`'s descent reaches the file, after the step whose watch the sensor refused.
#[test]
fn a_second_watch_named_at_an_unreadable_file_in_its_refusals_millisecond() {
    Scenario::new()
        .with(Op::write("p", 1))
        .with(Op::chmod("p", 0o200))
        .watch(Watch::at("p"))
        .watch(Watch::at("p").named("q").attached(2))
        .until(3000)
        .run()
        .pins(
            "
            2 p parked
            2 p pending
            4 p parked
            end p: parked; view unset; reference unset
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
    primed(w(ClassSet::STRUCTURE | held)).with(Op::write("w/f.txt", 4)).at(6000, op).until(10_000)
}

#[test]
fn a_touch_of_a_watched_file_under_content() {
    after_a_run(Mask::Content, Op::touch("w/f.txt")).run().pins(
        "
        4 idle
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
        4 idle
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
        4 idle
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
        4 idle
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
        4 idle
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
        4 idle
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
        4 idle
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
        4 idle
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
        4 idle
        2004 #1 held {f.txt=4 prime.txt=1} diff c:[prime.txt]
        2304 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// A write through a shared mapping, a change no `write(2)` makes; a read through one makes none.
#[test]
fn a_write_through_a_mapping_of_a_watched_file_under_content() {
    after_a_run(Mask::Content, Op::map_write("w/f.txt")).run().pins(
        "
        4 idle
        2004 #1 held {f.txt=4 prime.txt=1} diff c:[prime.txt]
        2304 idle
        7002 #2 held {f.txt=4 prime.txt=1} diff m:[f.txt]
        7302 idle
        end: idle; view = disk; reference = disk
        ",
    );
}

/// A second name made for a watched file at 6000, and removed at 8000. inotify refuses the second
/// name its watch, so the run it starts leaves an entry no watch speaks for, and its exit takes a
/// read where kqueue's takes none.
#[test]
fn a_second_link_made_and_removed() {
    let answer = after_a_run(Mask::Content, Op::link("w/f.txt", "w/f2"))
        .at(8000, Op::remove("w/f2"))
        .until(12_000)
        .run();
    let pin = [
        "4 idle",
        "2004 #1 held {f.txt=4 prime.txt=1} diff c:[prime.txt]",
        "2304 idle",
        "7004 #2 held {f.txt=4 f2=4 prime.txt=1} diff c:[f2]",
        per_watcher("7304 idle", "7306 idle"),
        "9002 #3 held {f.txt=4 prime.txt=1} diff d:[f2]",
        "9302 idle",
        "end: idle; view = disk; reference = disk",
    ];
    answer.pins(&pin.join("\n"));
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
            4 idle
            2002 #1 held file=5 diff m:[.]
            2302 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

#[test]
fn a_chmod_of_the_watched_directory_under_metadata() {
    after_a_run(Mask::Metadata, Op::chmod("w", 0o700)).run().pins(
        "
        4 idle
        2004 #1 held {f.txt=4 prime.txt=1} diff c:[prime.txt]
        2306 idle
        end: idle; view = disk; reference = disk
        ",
    );
}
