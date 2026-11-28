//! H: a writer that never pauses, and a watched name whose object is replaced.

use super::{Answer, Daemon, Sandbox, Watch, stamped_after};
use crate::per_watcher;
use specter_bin::testkit::world::Op;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::thread;
use std::time::{Duration, Instant};

/// `w` holding `f`, empty, watched; `settle` 500 ms, and a deadline no writer here reaches.
fn one_file() -> Daemon {
    let d = Sandbox::new()
        .with(&Op::mkdir("w"))
        .with(&Op::write("w/f", 0))
        .watch(Watch::at("w").settle(500).max_settle(60_000))
        .start();
    d.settles();
    d
}

/// The watch's one run came a `settle` after `f`'s last write, give or take the stamps' tick, and
/// what a busy daemon adds before it.
fn runs_a_settle_after_the_last_write(d: &Daemon) {
    stamped_after(
        &d.path("w/f"),
        &d.runs_file("w"),
        Duration::from_millis(490)..Duration::from_millis(900),
    );
}

/// H9: a writer that never pauses, on a mask with `content`, for two seconds: one run, on the whole
/// file, a `settle` after its last write.
#[test]
fn h09_a_writer_that_never_pauses() {
    let d = one_file();
    let mut f = OpenOptions::new().append(true).open(d.path("w/f")).expect("f opens");
    let until = Instant::now() + Duration::from_secs(2);
    let mut bytes = 0;
    while Instant::now() < until {
        f.write_all(b"x").expect("f is written");
        bytes += 1;
    }
    drop(f);
    let _ = d.until("w", |shown| shown.fire_count == 1 && shown.rests());
    runs_a_settle_after_the_last_write(&d);
    d.stop().pins(&format!("#1 held {{f={bytes}}}\nend: idle; fired 1"));
}

/// H9's control: a lone write from rest runs a `settle` after it.
#[test]
fn h09_a_lone_write_from_rest() {
    let d = one_file();
    d.make(&Op::append("w/f", 1));
    let _ = d.until("w", |shown| shown.fire_count == 1 && shown.rests());
    runs_a_settle_after_the_last_write(&d);
    d.stop().pins(
        "
        #1 held {f=1}
        end: idle; fired 1
        ",
    );
}

/// `app.log` (10 bytes) under `watches`, each settling in 500 ms: appended once; rotated — renamed
/// away, and a new file made at its name; then appended five times, 300 ms apart.
fn rotated(watches: impl IntoIterator<Item = Watch>) -> Answer {
    let d = watches
        .into_iter()
        .fold(Sandbox::new().with(&Op::mkdir("w")).with(&Op::write("w/app.log", 10)), |s, w| {
            s.watch(w.settle(500))
        })
        .start();
    d.settles();
    d.make(&Op::append("w/app.log", 1));
    d.settles();
    d.make(&Op::rename("w/app.log", "w/app.log.1"));
    d.make(&Op::write("w/app.log", 3));
    d.settles();
    for _ in 0..5 {
        d.make(&Op::append("w/app.log", 1));
        thread::sleep(Duration::from_millis(300));
    }
    d.settles();
    d.stop()
}

/// H10's control: the rotated name under one watch.
#[test]
fn h10_a_rotated_log_under_one_watch() {
    rotated([Watch::at("w")]).pins(
        "
        #1 held {app.log=11}
        #2 held {app.log=3 app.log.1=11}
        #3 held {app.log=8 app.log.1=11}
        end: idle; fired 3
        ",
    );
}

#[test]
fn h10_a_rotated_log_under_two_watches_of_two_masks() {
    rotated([Watch::at("w"), Watch::at("w").named("per").per_file()]).pins(per_watcher(
        "
        w #1 held {app.log=11}
        w #2 held {app.log=3 app.log.1=11}
        per #1 held {app.log=11} per-file[app.log]
        per #2 held {app.log=3 app.log.1=11} per-file[app.log]
        per #3 held {app.log=3 app.log.1=11} per-file[app.log.1]
        end w: idle; fired 2
        end per: idle; fired 3
        ",
        "
        w #1 held {app.log=11}
        w #2 held {app.log=3 app.log.1=11}
        w #3 held {app.log=8 app.log.1=11}
        per #1 held {app.log=11} per-file[app.log]
        per #2 held {app.log=3 app.log.1=11} per-file[app.log]
        per #3 held {app.log=3 app.log.1=11} per-file[app.log.1]
        per #4 held {app.log=8 app.log.1=11} per-file[app.log]
        end w: idle; fired 3
        end per: idle; fired 4
        ",
    ));
}

#[test]
fn h10_a_rotated_log_under_two_watches_of_one_mask() {
    rotated([Watch::at("w"), Watch::at("w").named("w2").max_settle(7_200_000)]).pins(
        "
        w #1 held {app.log=11}
        w #2 held {app.log=3 app.log.1=11}
        w2 #1 held {app.log=11}
        w2 #2 held {app.log=3 app.log.1=11}
        end w: idle; fired 2
        end w2: idle; fired 2
        ",
    );
}

/// `w/build` watched, replaced — a new directory made, the old one removed, the new one moved to
/// its name, so that no file system hands the old one's number to the name — then a file made in
/// it; under an outer watch at `w` or alone. Every watch settles in 500 ms.
fn rebuilt(watches: impl IntoIterator<Item = Watch>) -> Answer {
    let d = watches
        .into_iter()
        .fold(Sandbox::new().with(&Op::mkdir("w")).with(&Op::mkdir("w/build")), |s, w| {
            s.watch(w.settle(500))
        })
        .start();
    d.settles();
    d.make(&Op::write("w/build/first", 0));
    d.settles();
    d.make(&Op::mkdir("w/build.new"));
    d.make(&Op::remove_all("w/build"));
    d.make(&Op::rename("w/build.new", "w/build"));
    d.settles();
    d.make(&Op::write("w/build/second", 0));
    d.settles();
    d.stop()
}

/// H10's control: the rebuilt directory under its own watch alone.
#[test]
fn h10_a_watched_directory_rebuilt() {
    rebuilt([Watch::at("w/build").named("inner")]).pins(
        "
        #1 held {first=0}
        #2 held {}
        #3 held {second=0}
        end: idle; fired 3
        ",
    );
}

#[test]
fn h10_a_watched_directory_rebuilt_under_an_outer_watch() {
    rebuilt([Watch::at("w/build").named("inner"), Watch::at("w").named("outer")]).pins(
        "
        inner #1 held {first=0}
        inner #2 held {}
        outer #1 held {build/first=0}
        outer #2 held {}
        end inner: idle; fired 2
        end outer: idle; fired 2
        ",
    );
}

/// A watch at `x/build/out`, the anchor alone in its parent; `first` made in it, then `build`
/// removed, then the path made again by `remake`, then `second` made in it. The watch settles in
/// 500 ms.
fn made_again(remake: impl FnOnce(&Daemon)) -> Answer {
    let d = Sandbox::new()
        .with(&Op::mkdir("x"))
        .with(&Op::mkdir("x/build"))
        .with(&Op::mkdir("x/build/out"))
        .watch(Watch::at("x/build/out").named("out").settle(500))
        .start();
    d.settles();
    d.make(&Op::write("x/build/out/first", 0));
    d.settles();
    d.make(&Op::remove_all("x/build"));
    d.settles();
    remake(&d);
    d.settles();
    d.make(&Op::write("x/build/out/second", 0));
    d.settles();
    d.stop()
}

/// H10's control: the path made again at once, under the parent claim the anchor's loss kept — made
/// beside it and moved to its name, so that no descent's look can fall between the parent and the
/// anchor.
#[test]
fn h10_a_watched_path_made_again_at_once_under_its_parent_claim() {
    made_again(|d| {
        d.make(&Op::mkdir("x/build.new"));
        d.make(&Op::mkdir("x/build.new/out"));
        d.make(&Op::rename("x/build.new", "x/build"));
    })
    .pins(
        "
        #1 held {first=0}
        #2 held {}
        #3 held {second=0}
        end: idle; fired 3
        ",
    );
}

/// The parent made again, and the anchor once that has settled.
#[test]
fn h10_a_watched_path_made_again_under_its_parent_claim() {
    made_again(|d| {
        d.make(&Op::mkdir("x/build"));
        d.settles();
        d.make(&Op::mkdir("x/build/out"));
    })
    .pins(
        "
        #1 held {first=0}
        end: pending; fired 1
        ",
    );
}
