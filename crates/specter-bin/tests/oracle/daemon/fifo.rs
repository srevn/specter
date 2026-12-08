//! A FIFO in the watched tree.

use super::{Daemon, Sandbox, Shown, Watch, has_reader};
use crate::STRUCTURE;
use specter_bin::testkit::world::Op;

/// `w` holding `a.txt`, watched under `watch`.
fn beside_a_file(watch: Watch) -> Sandbox {
    Sandbox::new().with(&Op::mkdir("w")).with(&Op::write("w/a.txt", 1)).watch(watch)
}

/// A FIFO made in the tree after the attach, then `a.txt` appended: the FIFO's making runs the watch,
/// and it is never opened — a writer finds no reader.
fn fifo_made_then_an_append(watch: Watch) -> Daemon {
    let daemon = beside_a_file(watch).start();
    daemon.settles();
    daemon.make(&Op::fifo("w/p"));
    daemon.settles();
    daemon.make(&Op::append("w/a.txt", 1));
    daemon.settles();
    assert!(!has_reader(&daemon.path("w/p")), "the daemon holds the FIFO open");
    daemon
}

#[test]
fn a_fifo_made_in_the_watched_tree() {
    fifo_made_then_an_append(Watch::at("w")).stop().pins(
        "
        #1 held {a.txt=1}
        #2 held {a.txt=2}
        end: idle; fired 2
        ",
    );
}

#[test]
fn a_fifo_made_in_the_watched_tree_structure_only() {
    fifo_made_then_an_append(Watch::at("w").events(STRUCTURE)).stop().pins(
        "
        #1 held {a.txt=1}
        end: idle; fired 1
        ",
    );
}

#[test]
fn a_fifo_in_the_watched_tree_at_the_attach() {
    let daemon = beside_a_file(Watch::at("w")).with(&Op::fifo("w/p")).start();
    daemon.settles();
    assert!(!has_reader(&daemon.path("w/p")), "the daemon holds the FIFO open");
    daemon.stop().pins("end: idle; fired 0");
}

/// A watch named at a FIFO waits for a file or a directory at its name, holding no reader of the
/// FIFO. The FIFO removed, and a directory made at its name, the watch is found: the directory's
/// making runs it, and a file made in it runs it again.
#[test]
fn a_watch_named_at_a_fifo() {
    let daemon = Sandbox::new().with(&Op::fifo("p")).watch(Watch::at("p")).start();
    daemon.settles();
    assert_eq!(daemon.until("p", Shown::rests).state, "pending");
    assert!(!has_reader(&daemon.path("p")), "the daemon holds the FIFO open");
    daemon.make(&Op::remove("p"));
    daemon.settles();
    daemon.make(&Op::mkdir("p"));
    daemon.settles();
    daemon.make(&Op::write("p/x", 1));
    daemon.settles();
    daemon.stop().pins(
        "
        #1 held {}
        #2 held {x=1}
        end: idle; fired 2
        ",
    );
}
