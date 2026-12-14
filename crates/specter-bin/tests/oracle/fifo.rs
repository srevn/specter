//! A FIFO in the watched tree.

use super::{DEFAULT, watch};
use specter_bin::testkit::world::{Op, Scenario, Watch};

/// A FIFO in the tree, its traffic beside an append that opens a burst.
#[test]
fn a_fifos_traffic_beside_a_change() {
    watch(DEFAULT)
        .with(Op::fifo("w/p"))
        .with(Op::write("w/a", 1))
        .at(1000, Op::traffic("w/p", 3))
        .at(1000, Op::append("w/a", 1))
        .run()
        .pins(
            "
            2 idle
            2002 #1 held {a=2 p(special)} diff m:[a]
            2302 idle
            end: idle; view = disk; reference = disk
            ",
        );
}

/// A watch named at a FIFO waits for a file or a directory at its name.
#[test]
fn a_watch_named_at_a_fifo() {
    Scenario::new().with(Op::fifo("p")).watch(Watch::at("p")).until(3000).run().pins(
        "
        0 pending
        end: pending; view unset; reference unset
        ",
    );
}

/// `a_watch_named_at_a_fifo`, then a regular file renamed over the FIFO, the one call that can
/// replace it: the file appears at the name the watch waits on, and runs it.
#[test]
fn a_file_renamed_over_a_watched_fifo() {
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
            0 pending
            2004 #1 held file=1 diff c:[.]
            2304 idle
            end: idle; view = disk; reference = disk
            ",
        );
}
