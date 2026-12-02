//! F: the command's own writes against its completion, and what a stop reaches: the gate's cancel,
//! a stage's `timeout`.

use super::{Daemon, POLL, Sandbox, Shown, Watch, stamped_after};
use nix::errno::Errno;
use nix::sys::signal::kill;
use nix::unistd::Pid;
use specter_bin::testkit::world::Op;
use std::fs;
use std::thread;
use std::time::{Duration, Instant};

/// `w` holding `trig.log` and `out.log`, empty, watched by `watch`; `settle` 50 ms.
fn triggered(watch: Watch) -> Daemon {
    let d = Sandbox::new()
        .with(&Op::mkdir("w"))
        .with(&Op::write("w/trig.log", 0))
        .with(&Op::write("w/out.log", 0))
        .watch(watch.settle(50))
        .start();
    d.settles();
    d
}

/// `trig.log` appended `n` times, each once the last run's tail has settled: a write of a run stepped
/// after its completion would open a burst on the tree the run left.
fn triggers(d: &Daemon, n: usize) {
    for _ in 0..n {
        d.make(&Op::append("w/trig.log", 1));
        d.settles();
    }
}

/// F2: the command's last act a write in its own tree, appended.
#[test]
fn f02_the_commands_last_write_appends_to_its_tree() {
    let d = triggered(Watch::at("w").then(r#"printf x >> "$TREE/w/out.log""#));
    triggers(&d, 5);
    d.stop().pins(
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
fn f02_the_commands_last_write_creates_in_its_tree() {
    let d = triggered(Watch::at("w").then(r#"printf x > "$TREE/w/o$(($(wc -l < "$RUNS")))""#));
    triggers(&d, 5);
    d.stop().pins(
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

/// F13's actuator half: the gate's cancel reaches a command that writes as it dies, 300 ms after
/// its SIGTERM and so after the gate's read, which was taken while it lived; the dying write runs
/// the watch again, a `settle` after it. The command dies so on its first run alone.
#[test]
fn f13_the_command_writes_as_it_dies() {
    let d = Sandbox::new()
        .with(&Op::mkdir("w"))
        .with(&Op::write("w/a", 1))
        .watch(Watch::at("w").settle(100).max_settle(500).then(
            r#"[ -e "$RUNS.died" ] && exit 0
: > "$RUNS.died"
trap 'sleep 0.3; : > "$TREE/w/late"; exit 0' TERM
i=0; while [ $i -lt 400 ]; do sleep 0.05; i=$((i + 1)); done"#,
        ))
        .start();
    d.settles();
    d.make(&Op::write("w/trig", 1));
    let _ = d.until("w", |shown| shown.fire_count == 2);
    d.settles();
    stamped_after(
        &d.path("w/late"),
        &d.runs_file("w"),
        Duration::from_millis(90)..Duration::from_millis(500),
    );
    d.stop().pins(
        "
        #1 held {a=1 trig=1}
        #2 held {a=1 late=0 trig=1}
        end: idle; fired 2
        ",
    );
}

/// F15: the actuator's diff file, on a watch that holds the daemon's `TMPDIR`: each run's file is
/// made before it starts and unlinked before its completion is sent, so a trigger runs once.
#[test]
fn f15_the_diff_file_on_a_watch_holding_tmpdir() {
    let d = Sandbox::new()
        .with(&Op::mkdir("w"))
        .with(&Op::mkdir("w/tmp"))
        .with(&Op::write("w/trig.log", 0))
        .watch(Watch::at("w").settle(50).exec(&["/bin/sh", "-c", "true", "${specter.created}"]))
        .tmpdir("w/tmp")
        .start();
    d.settles();
    triggers(&d, 5);
    d.stop().pins("end: idle; fired 5");
}

/// F16: a command that leaves a writer behind, on its first run; the writer appends 300 ms after
/// the command exits, well after the exit's read, and runs the watch again.
#[test]
fn f16_a_command_that_leaves_a_writer_behind() {
    let d = triggered(Watch::at("w").then(
        r#"[ -e "$RUNS.left" ] || { : > "$RUNS.left"; (sleep 0.3; printf x >> "$TREE/w/out.log") & }"#,
    ));
    d.make(&Op::append("w/trig.log", 1));
    let _ = d.until("w", |shown| shown.fire_count == 2);
    d.settles();
    d.stop().pins(
        "
        #1 held {out.log=0 trig.log=1}
        #2 held {out.log=1 trig.log=1}
        end: idle; fired 2
        ",
    );
}

/// F16, by a signal: a wrapper that starts a child and waits for it, stopped at its `timeout`. The
/// stop reaches the wrapper's group, and the child dies with it.
#[test]
fn f16_a_wrapper_stopped_at_its_timeout() {
    let d = Sandbox::new()
        .with(&Op::mkdir("w"))
        .watch(Watch::at("w").timeout(500).then(
            r#"sleep 30 & echo $! > "$RUNS.child"
wait"#,
        ))
        .start();
    d.settles();
    d.make(&Op::write("w/trig", 1));
    let _ = d.until("w", |shown| shown.state == "awaiting");
    let _ = d.until("w", Shown::rests);

    let child = fs::read_to_string(d.kept("w", "child")).expect("the child's pid");
    let child = Pid::from_raw(child.trim().parse().expect("a pid"));
    // A child the stop killed still answers `kill` until its new parent reaps it. The wait is far
    // shorter than the child's own 30 s, so one the stop missed fails the row instead of ending.
    let deadline = Instant::now() + Duration::from_secs(5);
    while kill(child, None) != Err(Errno::ESRCH) {
        assert!(Instant::now() < deadline, "the child dies with its wrapper's stop");
        thread::sleep(POLL);
    }
    d.stop().pins(
        "
        #1 held {trig=1}
        end: idle; fired 1
        ",
    );
}
