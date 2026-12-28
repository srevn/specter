//! While the command runs.

use super::{POLL, Sandbox, Shown, Watch, stamped_after};
use nix::errno::Errno;
use nix::sys::signal::kill;
use nix::unistd::Pid;
use specter_bin::testkit::world::Op;
use std::fs;
use std::thread;
use std::time::{Duration, Instant};

/// The actuator's half of the stepped world's `the_command_never_reports`: a command that never
/// reports — it takes SIGTERM and lives on — is stopped at its deadline, four `max_settle` after it
/// starts: one SIGTERM there, and SIGKILL a grace later. The watch awaits it while it lives, and
/// rests once it is dead.
#[test]
fn the_command_never_reports() {
    let daemon = Sandbox::new()
        .with(&Op::mkdir("w"))
        .with(&Op::write("w/a", 1))
        .watch(Watch::at("w").settle(100).max_settle(500).then(
            r#"echo $$ > "$RUNS.pid"
trap 'echo term >> "$RUNS.term"' TERM
i=0; while [ $i -lt 400 ]; do sleep 0.05; i=$((i + 1)); done"#,
        ))
        .start();
    daemon.settles();
    daemon.make(&Op::write("w/trig", 1));
    let _ = daemon.until("w", |shown| shown.state == "awaiting");
    let term = daemon.kept("w", "term");
    let deadline = Instant::now() + Duration::from_secs(5);
    while !term.exists() {
        assert!(Instant::now() < deadline, "the command is stopped at its deadline");
        thread::sleep(POLL);
    }
    // Between its stop and its kill, the command lives, and the watch awaits it.
    let pid = fs::read_to_string(daemon.kept("w", "pid")).expect("the command's pid");
    let pid = Pid::from_raw(pid.trim().parse().expect("a pid"));
    assert_eq!(kill(pid, None), Ok(()), "the command lives on past its stop");
    assert_eq!(daemon.show("w").map(|shown| shown.state).as_deref(), Some("awaiting"));

    // A process its stop killed still answers `kill` until it is reaped. The wait ends long before
    // the command's own twenty seconds, so a stop that missed fails the test instead of ending.
    let deadline = Instant::now() + Duration::from_secs(12);
    while kill(pid, None) != Err(Errno::ESRCH) {
        assert!(Instant::now() < deadline, "the command dies of its SIGKILL");
        thread::sleep(POLL);
    }
    let _ = daemon.until("w", Shown::rests);
    assert_eq!(fs::read_to_string(&term).ok().as_deref(), Some("term\n"), "one SIGTERM");
    stamped_after(
        &daemon.runs_file("w"),
        &term,
        Duration::from_millis(1800)..Duration::from_millis(2600),
    );
    daemon.stop().pins(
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
    let mut daemon = Sandbox::new()
        .with(&Op::mkdir("w"))
        .watch(Watch::at("w").then("kill 0"))
        .own_group()
        .start();
    daemon.settles();
    daemon.make(&Op::write("w/trig", 1));
    let _ = daemon.until("w", |shown| shown.state != "idle");
    assert_eq!(daemon.idles_or_exits(), "idle", "the command's signal reaches the command alone");
    daemon.stop().pins(
        "
        #1 held {trig=1}
        end: idle; fired 1
        ",
    );
}

/// A block's `actions` from its file to their processes: a predicate that fails runs its `else`,
/// one that exits 0 its `then`, a pipe, and what stands after the conditional runs after either.
#[test]
fn a_predicate_picks_the_branch_that_runs() {
    let daemon = Sandbox::new()
        .with(&Op::mkdir("w"))
        .watch(Watch::at("w").actions(
            r#"[
  { when = { exec = ["test", "-f", "flag"] },
    then = [{ pipe = [{ exec = ["echo", "then"] }, { exec = ["tee", "-a", "../../runs/w"] }] }],
    else = [{ exec = ["sh", "-c", "echo else >> ../../runs/w"] }] },
  { exec = ["sh", "-c", "echo after >> ../../runs/w"] },
]"#,
        ))
        .start();
    daemon.settles();
    daemon.make(&Op::write("w/trig", 1));
    daemon.settles();
    daemon.make(&Op::write("w/flag", 1));
    daemon.settles();
    daemon.stop().pins(
        "
        #1 else
        #2 after
        #3 then
        #4 after
        end: idle; fired 2
        ",
    );
}
