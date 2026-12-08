//! The daemon's log on its stderr, read through a pipe.

use super::{Daemon, PATIENCE, Sandbox, terminate, wait_for_socket};
use std::io::Read as _;
use std::process::{Command, Stdio};

/// The first line a daemon logs to its stderr, a pipe, under `env`: the three variables a client
/// verb's `--color=auto` reads are taken out of the test's own environment first.
fn first_line(env: &[(&str, &str)]) -> String {
    let sb = Sandbox::new();
    let mut child = Command::new(env!("CARGO_BIN_EXE_specter"))
        .arg("run")
        .arg("--config")
        .arg(&sb.config)
        .arg("--socket")
        .arg(&sb.socket)
        .args(["--log-destination", "stderr", "--log-level", "info"])
        .env_remove("NO_COLOR")
        .env_remove("CLICOLOR")
        .env_remove("CLICOLOR_FORCE")
        .envs(env.iter().copied())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("spawn specter: {e}"));
    let mut stderr = child.stderr.take().expect("a piped stderr");
    let daemon = Daemon(Some(child));
    assert!(wait_for_socket(&sb.socket, PATIENCE), "the daemon never bound its socket");
    // Read once the daemon has exited, so the read ends where its stderr does.
    assert!(terminate(daemon).success(), "the daemon exits cleanly");
    let mut log = String::new();
    stderr.read_to_string(&mut log).expect("the daemon's stderr reads");
    log.lines().next().expect("the daemon logs a line").to_owned()
}

/// The stderr log is coloured by the rule a client verb's `--color=auto` takes: on a pipe, coloured
/// where `CLICOLOR_FORCE` asks, and plain where `NO_COLOR` asks beside it.
#[test]
fn the_stderr_log_is_coloured_by_the_rule_a_client_verb_takes() {
    let forced = first_line(&[("CLICOLOR_FORCE", "1")]);
    assert!(forced.contains('\x1b'), "coloured where CLICOLOR_FORCE asks: {forced:?}");
    let refused = first_line(&[("CLICOLOR_FORCE", "1"), ("NO_COLOR", "1")]);
    assert!(!refused.contains('\x1b'), "plain where NO_COLOR asks too: {refused:?}");
}
