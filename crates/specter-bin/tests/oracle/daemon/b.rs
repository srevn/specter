//! B: while the command runs.

use super::{Sandbox, Shown, Watch, stamped_after};
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use specter_bin::testkit::world::Op;
use std::fs;
use std::thread;
use std::time::Duration;

/// B6's actuator half: a command that never reports — it takes SIGTERM and lives on — is sent one
/// SIGTERM, at the gate's deadline four times `max_settle` after its fire, and nothing after it:
/// not at the deadline's second expiry, where a cancel sent again would land. The watch reads its
/// tree at the deadline and rests while the command lives.
#[test]
fn b06_the_command_never_reports() {
    let d = Sandbox::new()
        .with(&Op::mkdir("w"))
        .with(&Op::write("w/a", 1))
        .watch(Watch::at("w").settle(100).max_settle(500).then(
            r#"echo $$ > "$RUNS.pid"
trap 'echo term >> "$RUNS.term"' TERM
i=0; while [ $i -lt 400 ]; do sleep 0.05; i=$((i + 1)); done"#,
        ))
        .start();
    d.settles();
    d.make(&Op::write("w/trig", 1));
    let _ = d.until("w", |shown| shown.state == "awaiting");
    let _ = d.until("w", Shown::rests);
    thread::sleep(Duration::from_millis(2500));

    let term = d.kept("w", "term");
    assert_eq!(fs::read_to_string(&term).ok().as_deref(), Some("term\n"), "one SIGTERM");
    stamped_after(
        &d.runs_file("w"),
        &term,
        Duration::from_millis(1800)..Duration::from_millis(2600),
    );
    let pid = fs::read_to_string(d.kept("w", "pid")).expect("the command's pid");
    let pid = Pid::from_raw(pid.trim().parse().expect("a pid"));
    assert_eq!(kill(pid, None), Ok(()), "the command lives");
    kill(pid, Signal::SIGKILL).expect("the command is killed");
    d.stop().pins(
        "
        #1 held {a=1 trig=1}
        end: idle; fired 1
        ",
    );
}

/// A command that signals its own process group leads a group of its own, so its `kill 0` reaches
/// it alone and the daemon runs on. The daemon leads a group of its own as well: a command that
/// shared the daemon's would stop the daemon, and not the test.
#[test]
fn a_command_that_signals_its_own_group() {
    let mut d = Sandbox::new()
        .with(&Op::mkdir("w"))
        .watch(Watch::at("w").then("kill 0"))
        .own_group()
        .start();
    d.settles();
    d.make(&Op::write("w/trig", 1));
    let _ = d.until("w", |shown| shown.state != "idle");
    assert_eq!(d.idles_or_exits(), "idle", "the command's signal reaches the command alone");
    d.stop().pins(
        "
        #1 held {trig=1}
        end: idle; fired 1
        ",
    );
}
