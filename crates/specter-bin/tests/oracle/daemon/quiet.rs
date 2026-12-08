//! What a quiet window may be read as.

use super::{Answer, Sandbox, Watch};
use specter_bin::testkit::world::Op;
use std::thread;
use std::time::Duration;

/// `app.log` (10 bytes) under `watches`, each settling in 500 ms: appended once; rotated — renamed
/// away, and a new file made at its name; then appended five times, 300 ms apart.
fn rotated(watches: impl IntoIterator<Item = Watch>) -> Answer {
    let daemon = watches
        .into_iter()
        .fold(
            Sandbox::new().with(&Op::mkdir("w")).with(&Op::write("w/app.log", 10)),
            |sandbox, watch| sandbox.watch(watch.settle(500)),
        )
        .start();
    daemon.settles();
    daemon.make(&Op::append("w/app.log", 1));
    daemon.settles();
    daemon.make(&Op::rename("w/app.log", "w/app.log.1"));
    daemon.make(&Op::write("w/app.log", 3));
    daemon.settles();
    for _ in 0..5 {
        daemon.make(&Op::append("w/app.log", 1));
        thread::sleep(Duration::from_millis(300));
    }
    daemon.settles();
    daemon.stop()
}

/// The control: the rotated name under one watch.
#[test]
fn a_rotated_log_under_one_watch() {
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
fn a_rotated_log_under_two_watches_of_two_masks() {
    rotated([Watch::at("w"), Watch::at("w").named("per").per_file()]).pins(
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
    );
}

#[test]
fn a_rotated_log_under_two_watches_of_one_mask() {
    rotated([Watch::at("w"), Watch::at("w").named("w2").max_settle(7_200_000)]).pins(
        "
        w #1 held {app.log=11}
        w #2 held {app.log=3 app.log.1=11}
        w #3 held {app.log=8 app.log.1=11}
        w2 #1 held {app.log=11}
        w2 #2 held {app.log=3 app.log.1=11}
        w2 #3 held {app.log=8 app.log.1=11}
        end w: idle; fired 3
        end w2: idle; fired 3
        ",
    );
}
