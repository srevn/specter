//! E: a FIFO, and a client when the descriptors are gone.

use super::{Daemon, Sandbox, Shown, Watch, has_reader};
use crate::{STRUCTURE, per_watcher};
use specter_bin::testkit::world::Op;
use std::thread;
use std::time::Duration;

/// `w` holding `a.txt`, watched under `watch`.
fn beside_a_file(watch: Watch) -> Sandbox {
    Sandbox::new().with(&Op::mkdir("w")).with(&Op::write("w/a.txt", 1)).watch(watch)
}

/// A FIFO made in the tree after the attach, then `a.txt` appended: the FIFO's making runs the watch,
/// and it is never opened — a writer finds no reader.
fn fifo_made_then_an_append(watch: Watch) -> Daemon {
    let d = beside_a_file(watch).start();
    d.settles();
    d.make(&Op::fifo("w/p"));
    d.settles();
    d.make(&Op::append("w/a.txt", 1));
    d.settles();
    assert!(!has_reader(&d.path("w/p")), "the daemon holds the FIFO open");
    d
}

/// E17: a FIFO in the watched tree.
#[test]
fn e17_a_fifo_made_in_the_watched_tree() {
    fifo_made_then_an_append(Watch::at("w")).stop().pins(
        "
        #1 held {a.txt=1}
        #2 held {a.txt=2}
        end: idle; fired 2
        ",
    );
}

#[test]
fn e17_a_fifo_made_in_the_watched_tree_structure_only() {
    fifo_made_then_an_append(Watch::at("w").events(STRUCTURE)).stop().pins(
        "
        #1 held {a.txt=1}
        end: idle; fired 1
        ",
    );
}

#[test]
fn e17_a_fifo_in_the_watched_tree_at_the_attach() {
    let d = beside_a_file(Watch::at("w")).with(&Op::fifo("w/p")).start();
    d.settles();
    assert!(!has_reader(&d.path("w/p")), "the daemon holds the FIFO open");
    d.stop().pins("end: idle; fired 0");
}

/// E17's anchor: a watch named at a FIFO waits for a file or a directory at its name, holding no
/// reader of the FIFO. The FIFO removed, and a directory made at its name once the watch has settled
/// on the name's absence, the watch is found: the directory's making runs it, and a file made in it
/// runs it again. Made at once, the directory would race the watch's look for the absence: inotify's
/// two records sometimes let the look see it, and kqueue's one note never does.
#[test]
fn e17_a_watch_named_at_a_fifo() {
    let d = Sandbox::new().with(&Op::fifo("p")).watch(Watch::at("p")).start();
    d.settles();
    assert_eq!(d.until("p", Shown::rests).state, "pending");
    assert!(!has_reader(&d.path("p")), "the daemon holds the FIFO open");
    d.make(&Op::remove("p"));
    d.settles();
    d.make(&Op::mkdir("p"));
    d.settles();
    d.make(&Op::write("p/x", 1));
    d.settles();
    d.stop().pins(
        "
        #1 held {}
        #2 held {x=1}
        end: idle; fired 2
        ",
    );
}

/// E18: descriptors exhausted, then a client. Under a limit of 64, on kqueue the Seed's binds of
/// 120 files take every descriptor the daemon has, and the first client after them stops it before
/// it says it is idle; inotify's watches take none. No client connects until the binds are long done:
/// one connected across them would hand its descriptor back as it left, and let in the rest.
#[test]
fn e18_descriptors_exhausted_then_a_client() {
    let mut d = (0..120)
        .fold(Sandbox::new().with(&Op::mkdir("w")), |s, i| {
            s.with(&Op::write(format!("w/f{i:03}"), 0))
        })
        .watch(Watch::at("w"))
        .limit(64)
        .start();
    thread::sleep(Duration::from_secs(2));
    assert_eq!(d.idles_or_exits(), per_watcher("exits 0", "idle"));
}
