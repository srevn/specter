//! From a first event to the fire.

use super::{Daemon, Sandbox, Watch, stamped_after};
use specter_bin::testkit::world::Op;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::time::{Duration, Instant};

/// `w` holding `f`, empty, watched; `settle` 500 ms, and a deadline no writer here reaches.
fn one_file() -> Daemon {
    let daemon = Sandbox::new()
        .with(&Op::mkdir("w"))
        .with(&Op::write("w/f", 0))
        .watch(Watch::at("w").settle(500).max_settle(60_000))
        .start();
    daemon.settles();
    daemon
}

/// The watch's one run came a `settle` after `f`'s last write, give or take the stamps' tick, and
/// what a busy daemon adds before it.
fn runs_a_settle_after_the_last_write(daemon: &Daemon) {
    stamped_after(
        &daemon.path("w/f"),
        &daemon.runs_file("w"),
        Duration::from_millis(490)..Duration::from_millis(900),
    );
}

/// A writer that never pauses, on a mask with `content`, for two seconds: one run, on the whole file,
/// a `settle` after its last write.
#[test]
fn a_writer_that_never_pauses() {
    let daemon = one_file();
    let mut f = OpenOptions::new().append(true).open(daemon.path("w/f")).expect("f opens");
    let until = Instant::now() + Duration::from_secs(2);
    let mut bytes = 0;
    while Instant::now() < until {
        f.write_all(b"x").expect("f is written");
        bytes += 1;
    }
    drop(f);
    let _ = daemon.until("w", |shown| shown.fire_count == 1 && shown.rests());
    runs_a_settle_after_the_last_write(&daemon);
    daemon.stop().pins(&format!("#1 held {{f={bytes}}}\nend: idle; fired 1"));
}

/// `a_writer_that_never_pauses`'s control: a lone write from rest runs a `settle` after it.
#[test]
fn a_lone_write_from_rest() {
    let daemon = one_file();
    daemon.make(&Op::append("w/f", 1));
    let _ = daemon.until("w", |shown| shown.fire_count == 1 && shown.rests());
    runs_a_settle_after_the_last_write(&daemon);
    daemon.stop().pins(
        "
        #1 held {f=1}
        end: idle; fired 1
        ",
    );
}
