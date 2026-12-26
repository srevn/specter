//! From the command's exit to rest.

use super::{Daemon, POLL, Sandbox, Shown, Watch};
use nix::errno::Errno;
use nix::sys::signal::kill;
use nix::unistd::Pid;
use specter_bin::testkit::world::Op;
use std::fs;
use std::thread;
use std::time::{Duration, Instant};

/// `w` holding `trig.log` and `out.log`, empty, watched by `watch`; `settle` 50 ms.
fn triggered(watch: Watch) -> Daemon {
    let daemon = Sandbox::new()
        .with(&Op::mkdir("w"))
        .with(&Op::write("w/trig.log", 0))
        .with(&Op::write("w/out.log", 0))
        .watch(watch.settle(50))
        .start();
    daemon.settles();
    daemon
}

/// `trig.log` appended `count` times, each once the last run's tail has settled: a write of a run
/// stepped after its completion would open a burst on the tree the run left.
fn triggers(daemon: &Daemon, count: usize) {
    for _ in 0..count {
        daemon.make(&Op::append("w/trig.log", 1));
        daemon.settles();
    }
}

#[test]
fn the_commands_last_write_appends_to_its_tree() {
    let daemon = triggered(Watch::at("w").then(r#"printf x >> "$TREE/w/out.log""#));
    triggers(&daemon, 5);
    daemon.stop().pins(
        "
        #1 held {out.log=0 trig.log=1}
        #2 held {out.log=1 trig.log=2}
        #3 held {out.log=2 trig.log=3}
        #4 held {out.log=3 trig.log=4}
        #5 held {out.log=4 trig.log=5}
        end: idle; fired 5
        ",
    );
}

/// The `k`-th run makes `o<k>`.
#[test]
fn the_commands_last_write_creates_in_its_tree() {
    let daemon = triggered(Watch::at("w").then(r#"printf x > "$TREE/w/o$(($(wc -l < "$RUNS")))""#));
    triggers(&daemon, 5);
    daemon.stop().pins(
        "
        #1 held {out.log=0 trig.log=1}
        #2 held {o1=1 out.log=0 trig.log=2}
        #3 held {o1=1 o2=1 out.log=0 trig.log=3}
        #4 held {o1=1 o2=1 o3=1 out.log=0 trig.log=4}
        #5 held {o1=1 o2=1 o3=1 o4=1 out.log=0 trig.log=5}
        end: idle; fired 5
        ",
    );
}

/// The actuator's half of the stepped world's `the_command_writes_as_it_dies`: a command that writes
/// as it dies, 300 ms after the SIGTERM its deadline sends. The write is the run's, read by the read
/// after the command's exit, and runs nothing again. The command dies so on its first run alone.
#[test]
fn the_command_writes_as_it_dies() {
    let daemon = Sandbox::new()
        .with(&Op::mkdir("w"))
        .with(&Op::write("w/a", 1))
        .watch(Watch::at("w").settle(100).max_settle(500).then(
            r#"[ -e "$RUNS.died" ] && exit 0
: > "$RUNS.died"
trap 'sleep 0.3; : > "$TREE/w/late"; exit 0' TERM
i=0; while [ $i -lt 400 ]; do sleep 0.05; i=$((i + 1)); done"#,
        ))
        .start();
    daemon.settles();
    daemon.make(&Op::write("w/trig", 1));
    let _ = daemon.until("w", |shown| shown.state == "awaiting");
    let _ = daemon.until("w", Shown::rests);
    daemon.settles();
    assert!(daemon.path("w/late").exists(), "the command writes as it dies");
    daemon.stop().pins(
        "
        #1 held {a=1 trig=1}
        end: idle; fired 1
        ",
    );
}

/// The actuator's diff file, on a watch that holds the daemon's `TMPDIR`: a run's file is made as
/// its first command starts and unlinked before its last is answered, so a trigger runs once.
#[test]
fn the_diff_file_on_a_watch_holding_tmpdir() {
    let daemon = Sandbox::new()
        .with(&Op::mkdir("w"))
        .with(&Op::mkdir("w/tmp"))
        .with(&Op::write("w/trig.log", 0))
        .watch(Watch::at("w").settle(50).exec(&["/bin/sh", "-c", "true", "${specter.created}"]))
        .tmpdir("w/tmp")
        .start();
    daemon.settles();
    triggers(&daemon, 5);
    daemon.stop().pins("end: idle; fired 5");
}

/// The writer, left behind on the first run alone, appends 300 ms after the command exits, well after
/// the exit's read, and runs the watch again.
#[test]
fn a_command_that_leaves_a_writer_behind() {
    let daemon = triggered(Watch::at("w").then(
        r#"[ -e "$RUNS.left" ] || { : > "$RUNS.left"; (sleep 0.3; printf x >> "$TREE/w/out.log") & }"#,
    ));
    daemon.make(&Op::append("w/trig.log", 1));
    let _ = daemon.until("w", |shown| shown.fire_count == 2);
    daemon.settles();
    daemon.stop().pins(
        "
        #1 held {out.log=0 trig.log=1}
        #2 held {out.log=1 trig.log=1}
        end: idle; fired 2
        ",
    );
}

/// A wrapper that starts a child and waits for it, stopped at its `timeout`. The stop reaches the
/// wrapper's group, and the child dies with it.
#[test]
fn a_wrapper_stopped_at_its_timeout() {
    let daemon = Sandbox::new()
        .with(&Op::mkdir("w"))
        .watch(Watch::at("w").timeout(500).then(
            r#"sleep 30 & echo $! > "$RUNS.child"
wait"#,
        ))
        .start();
    daemon.settles();
    daemon.make(&Op::write("w/trig", 1));
    let _ = daemon.until("w", |shown| shown.state == "awaiting");
    let _ = daemon.until("w", Shown::rests);

    let child = fs::read_to_string(daemon.kept("w", "child")).expect("the child's pid");
    let child = Pid::from_raw(child.trim().parse().expect("a pid"));
    // A child the stop killed still answers `kill` until its new parent reaps it. The wait is far
    // shorter than the child's own 30 s, so one the stop missed fails the test instead of ending.
    let deadline = Instant::now() + Duration::from_secs(5);
    while kill(child, None) != Err(Errno::ESRCH) {
        assert!(Instant::now() < deadline, "the child dies with its wrapper's stop");
        thread::sleep(POLL);
    }
    daemon.stop().pins(
        "
        #1 held {trig=1}
        end: idle; fired 1
        ",
    );
}
