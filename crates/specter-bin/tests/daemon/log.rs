//! The daemon's log, read off its stderr, a pipe, and out of the file its config names.

use super::{
    Daemon, PATIENCE, Sandbox, one_shot, spawn_specter, subscribe, terminate, wait_for_idle,
    wait_for_socket, watched_anchor,
};
use std::ffi::OsStr;
use std::fs;
use std::io::Read as _;
use std::process::{Command, Stdio};

/// What a daemon on `sb`'s config writes to its stderr, a pipe, from its start to its stop, under
/// `env`: the three variables a client verb's `--color=auto` reads are taken out of the test's own
/// environment first. No flag says a word of the log.
fn stderr_of(sb: &Sandbox, env: &[(&str, &str)]) -> String {
    let mut child = Command::new(env!("CARGO_BIN_EXE_specter"))
        .arg("run")
        .arg("--config")
        .arg(&sb.config)
        .arg("--socket")
        .arg(&sb.socket)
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
    let mut text = String::new();
    stderr.read_to_string(&mut text).expect("the daemon's stderr reads");
    text
}

/// The stderr log is coloured by the rule a client verb's `--color=auto` takes: on a pipe, coloured
/// where `CLICOLOR_FORCE` asks, and plain where `NO_COLOR` asks beside it.
#[test]
fn the_stderr_log_is_coloured_by_the_rule_a_client_verb_takes() {
    let forced = stderr_of(&Sandbox::new(), &[("CLICOLOR_FORCE", "1")]);
    assert!(forced.contains('\x1b'), "coloured where CLICOLOR_FORCE asks: {forced:?}");
    let refused = stderr_of(&Sandbox::new(), &[("CLICOLOR_FORCE", "1"), ("NO_COLOR", "1")]);
    assert!(refused.contains("specter starting"), "the daemon logs its start: {refused:?}");
    assert!(!refused.contains('\x1b'), "plain where NO_COLOR asks too: {refused:?}");
}

/// A config that names the log's file, and no flag beside it: every line goes to the file, at the
/// level the config asks for, and none to stderr.
#[test]
fn the_log_goes_to_the_file_the_config_names() {
    let sb = Sandbox::new();
    let path = sb.log.display();
    let config = format!("[log]\nlevel = \"debug\"\npath = \"{path}\"\n");
    fs::write(&sb.config, config).expect("write config");
    assert_eq!(stderr_of(&sb, &[]), "", "no line goes to stderr");
    let log = sb.log_contents();
    let start = log.lines().next().expect("the daemon logs a line");
    assert!(
        start.contains(&format!("specter starting level=debug path={path} watches=0 ")),
        "{start}",
    );
}

/// A start that is refused says why where it was typed, on stderr and once, and exits 1: here a
/// second daemon's, at the socket the first answers at. Where the log is a file the refusal is its
/// last line too, at `error`.
#[test]
fn a_refused_start_says_why_where_it_was_typed() {
    let (running, refused) = (Sandbox::new(), Sandbox::new());
    let daemon = spawn_specter(&running, ["--no-config-watch"]);
    assert!(wait_for_socket(&running.socket, PATIENCE), "the daemon never bound its socket");
    let start = |log: &[&OsStr]| {
        let output = Command::new(env!("CARGO_BIN_EXE_specter"))
            .args(["run", "--no-config-watch", "--config"])
            .arg(&refused.config)
            .arg("--socket")
            .arg(&running.socket)
            .args(log)
            .output()
            .expect("specter runs");
        assert_eq!(output.status.code(), Some(1), "the start is refused");
        String::from_utf8(output.stderr).expect("stderr is text")
    };
    let why =
        format!("another specter daemon answers at {} (from --socket)", running.socket.display());

    assert_eq!(start(&["--log-path".as_ref(), refused.log.as_ref()]), format!("specter: {why}\n"));
    let log = refused.log_contents();
    let last = log.lines().last().expect("the refused daemon logs its start");
    assert!(last.contains(" ERROR ") && last.ends_with(&why), "{last}");

    let stderr = start(&[]);
    assert!(stderr.ends_with(&format!("\nspecter: {why}\n")), "behind the log's lines: {stderr}");
    assert_eq!(stderr.matches(&why).count(), 1, "and in none of them: {stderr}");

    assert!(terminate(daemon).success(), "the daemon it met runs on");
}

/// A log file a rotation moved away keeps what it held, and the next reload opens the path again:
/// its lines go to a new file there.
#[test]
fn a_rotated_log_is_opened_again_at_the_next_reload() {
    let sb = Sandbox::new();
    let daemon = spawn_specter(&sb, ["--no-config-watch"]);
    assert!(wait_for_socket(&sb.socket, PATIENCE), "the daemon never bound its socket");
    let rotated = sb.log.with_extension("log.1");
    fs::rename(&sb.log, &rotated).expect("rotate the log");
    one_shot(&sb.socket, r#"{"op":"reload"}"#).expect("reload request");
    assert!(terminate(daemon).success(), "the daemon exits cleanly");

    let [before, after] = [&rotated, &sb.log].map(|path| fs::read_to_string(path).expect("a log"));
    assert!(before.contains("specter starting"), "the start's line stays: {before:?}");
    assert!(!before.contains("config_taken"), "and the reload's is not in it: {before:?}");
    assert!(after.contains("config_taken  via=ipc"), "it is in the new file: {after:?}");
}

/// A command that cannot start is named by its program as the config writes it, a pipe's by the stage
/// refused and not one beside it: one the system has no program for, or one that names a variable
/// that is not set.
#[test]
fn a_command_that_cannot_start_is_named_by_its_program() {
    let sb = Sandbox::new();
    let anchor = watched_anchor(&sb);
    let config = format!(
        r#"
[[watch]]
name    = "misspelt"
path    = "{path}"
settle  = "50ms"
actions = [{{ pipe = [
  {{ exec = ["cat"] }}, {{ exec = ["no-such-program", "a"] }}, {{ exec = ["cat"] }},
] }}]

[[watch]]
name    = "unset"
path    = "{path}"
settle  = "50ms"
actions = [{{ pipe = [
  {{ exec = ["cat"] }}, {{ exec = ["${{env.SPECTER_UNSET}}/tool", "a"] }}, {{ exec = ["cat"] }},
] }}]
"#,
        path = anchor.display(),
    );
    fs::write(&sb.config, config).expect("write config");
    let daemon = spawn_specter(&sb, ["--no-config-watch"]);
    assert!(wait_for_idle(&sb.socket, PATIENCE), "each watch comes to rest");
    let mut failures = subscribe(&sb.socket, r#"{"op":"subscribe","tags":["run_failed"]}"#);

    fs::write(anchor.join("change"), "x").expect("write into the tree");
    // One a watch, each said once its command was refused.
    let failed: Vec<String> = failures.by_ref().take(2).collect();
    assert_eq!(failed.len(), 2, "each run fails: {failed:?}");
    // The log's writer has written its last line once the daemon has exited.
    assert!(terminate(daemon).success(), "the daemon exits cleanly");
    let log = sb.log_contents();
    for line in [
        "spawn failed watch=misspelt exec=no-such-program cwd=",
        "resolver error; aborting step watch=unset exec=${env.SPECTER_UNSET}/tool error=",
    ] {
        assert!(log.contains(line), "`{line}` is not in the log:\n{log}");
    }
}
