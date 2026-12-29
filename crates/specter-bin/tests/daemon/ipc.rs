//! Integration tests for the operator IPC surface: each test drives client behaviour over real
//! `UnixStream` pairs, or through the `specter` client verbs as subprocesses.

use super::{
    DisabledSourceSnapshot, OK, PATIENCE, POLL, ReloadTriggerSnapshot, ResponseSnapshot, Sandbox,
    ShowResponseSnapshot, ask, await_exit, list, one_shot, one_watch_config, poll_status_until,
    spawn_specter, status, subscribe, terminate, wait_for_idle, wait_for_socket, watched_anchor,
};
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::iter;
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

// ---------- status round-trip ----------------------------------------

/// Headline test: spawn the daemon, send `{"op":"status"}` over the socket, parse a `StatusResponse`.
/// Proves the whole path a request takes end to end: read off its connection, dispatched in the
/// driver's tick (`serve_clients`), projected (`project::status`) and answered on the connection.
/// Read once the config file's own watch has read the file, the one tree at work at a start.
#[test]
fn status_round_trip() {
    let sb = Sandbox::new();
    let child = spawn_specter(&sb, std::iter::empty::<&str>());
    assert!(wait_for_socket(&sb.socket, PATIENCE), "daemon never bound its socket");

    let status = poll_status_until(&sb.socket, |answer| answer.watch_active == 0, PATIENCE)
        .expect("the config file's own watch reads the file");
    assert_eq!(status.attached_count, 0, "empty config ⇒ zero attached");
    assert_eq!(status.dynamic_attached, 0);
    assert_eq!(status.watch_disabled_toml, 0);
    assert_eq!(status.watch_disabled_runtime, 0);
    assert_eq!(status.reload_count, 0, "no reload triggered yet");
    assert!(status.last_reload.is_none() && status.config_refused.is_none(), "nor any said");
    assert!(
        !status.start_wall.is_empty(),
        "start_wall projection writes a non-empty RFC 3339 token"
    );
    assert_eq!(status.config_path, sb.config, "projection reports config path");
    assert!(status.uptime_secs < 60, "the daemon started moments ago, in seconds");
    assert_eq!(status.socket_path, sb.socket, "projection reports bound path");

    let exit = terminate(child);
    assert!(exit.success(), "clean exit; got {exit:?}");
}

// ---------- a clean exit ---------------------------------------------

/// A clean exit unlinks its socket, so a daemon started next binds the path at once, and leaves its
/// last line in the log: said once every thread the daemon joins has ended, it is in the file once
/// the process has.
#[test]
fn a_clean_exit_unlinks_its_socket_and_leaves_its_last_line_in_the_log() {
    let sb = Sandbox::new();
    let child = spawn_specter(&sb, std::iter::empty::<&str>());
    assert!(wait_for_socket(&sb.socket, PATIENCE), "daemon never bound its socket");

    let exit = terminate(child);
    assert!(exit.success(), "clean exit; got {exit:?}");

    assert!(!sb.socket.exists(), "socket file persisted after graceful shutdown");
    let log = sb.log_contents();
    assert!(log.contains("specter exited cleanly"), "the last line is not in the log:\n{log}");
}

// ---------- a second termination -------------------------------------

/// A second termination ends the daemon as a first does, but that its commands have no more grace:
/// one that ignores its SIGTERM is killed long before that is over, what the run came to is the
/// stream's last line, and the socket's file is gone. The status is 130.
#[test]
fn a_second_termination_kills_and_says_what_its_commands_came_to() {
    let sb = Sandbox::new();
    let anchor = watched_anchor(&sb);
    let ignoring = sb.dir.join("ignoring");
    let config = format!(
        r#"
[[watch]]
name    = "stubborn"
path    = "{path}"
settle  = "50ms"
actions = [{{ exec = [
  "/bin/sh", "-c", "trap '' TERM; touch $0; while :; do sleep 0.05; done", "{ignoring}",
] }}]
"#,
        path = anchor.display(),
        ignoring = ignoring.display(),
    );
    fs::write(&sb.config, config).expect("write config");
    let mut daemon = spawn_specter(&sb, ["--no-config-watch"]);
    assert!(wait_for_idle(&sb.socket, PATIENCE), "the watch comes to rest");
    let failures = subscribe(&sb.socket, r#"{"op":"subscribe","tags":["run_failed"]}"#);

    fs::write(anchor.join("change"), "x").expect("write into the tree");
    // Told to stop before its `trap`, the shell would end of the SIGTERM, and nothing be killed.
    let stop = Instant::now() + PATIENCE;
    while !ignoring.exists() {
        assert!(Instant::now() < stop, "the command never ran:\n{}", sb.log_contents());
        thread::sleep(POLL);
    }
    let pid = Pid::from_raw(daemon.child_mut().id().cast_signed());
    let asked = Instant::now();
    // One of each: two of one kind that no tick comes between are one.
    for signal in [Signal::SIGINT, Signal::SIGTERM] {
        kill(pid, signal).expect("signal the daemon");
    }
    let exit = await_exit(daemon.child_mut()).expect("the daemon exits");
    let took = asked.elapsed();

    assert_eq!(exit.code(), Some(130), "the log:\n{}", sb.log_contents());
    assert!(took < Duration::from_secs(3), "of a grace of five seconds it took {took:?}");
    let failures: Vec<serde_json::Value> =
        failures.map(|line| serde_json::from_str(&line).expect("a line is JSON")).collect();
    let [failed] = &failures[..] else { panic!("one run fails: {failures:?}") };
    assert_eq!([&failed["watch"], &failed["last"]["kind"]], ["stubborn", "stopped"]);
    assert!(!sb.socket.exists(), "the socket's file is gone");
}

// ---------- malformed / unknown request ------------------------------

/// A line that is no JSON is refused as `malformed` without dropping the connection — the loop is
/// ready for another request line.
#[test]
fn malformed_request_returns_err() {
    let sb = Sandbox::new();
    let child = spawn_specter(&sb, std::iter::empty::<&str>());
    assert!(wait_for_socket(&sb.socket, PATIENCE), "daemon never bound its socket");

    let line = one_shot(&sb.socket, "not json").expect("send malformed");
    let response: ResponseSnapshot = serde_json::from_str(line.trim_end()).expect("parse response");
    match response {
        ResponseSnapshot::Err { code, error } => {
            assert_eq!(code, "malformed", "a line that is no JSON");
            assert!(!error.is_empty(), "Err carries a non-empty error message");
        }
        other => panic!("expected Err, got {other:?}"),
    }

    let exit = terminate(child);
    assert!(exit.success(), "clean exit; got {exit:?}");
}

/// An `op` that is no verb's is refused as `malformed`, as a line that is no JSON is.
#[test]
fn unknown_op_returns_err() {
    let sb = Sandbox::new();
    let child = spawn_specter(&sb, std::iter::empty::<&str>());
    assert!(wait_for_socket(&sb.socket, PATIENCE), "daemon never bound its socket");

    let line = one_shot(&sb.socket, r#"{"op":"frobnicate"}"#).expect("send unknown op");
    let response: ResponseSnapshot = serde_json::from_str(line.trim_end()).expect("parse response");
    match response {
        ResponseSnapshot::Err { code, error } => {
            assert_eq!(code, "malformed", "unknown op surfaces as malformed");
            assert!(!error.is_empty(), "Err carries a non-empty error message");
        }
        other => panic!("expected Err, got {other:?}"),
    }

    let exit = terminate(child);
    assert!(exit.success(), "clean exit; got {exit:?}");
}

// ---------- reload via IPC -------------------------------------------

/// `{"op":"reload"}` reloads the config and bumps `reload_count`. A follow-up `status` call carries
/// the updated counter and the reload, `via` `ipc`.
#[test]
fn reload_via_ipc_increments_counters() {
    let sb = Sandbox::new();
    let child = spawn_specter(&sb, std::iter::empty::<&str>());
    assert!(wait_for_socket(&sb.socket, PATIENCE), "daemon never bound its socket");

    assert_eq!(status(&sb.socket).reload_count, 0, "no reload yet");

    let reply = one_shot(&sb.socket, r#"{"op":"reload"}"#).expect("reload");
    let response: ResponseSnapshot = serde_json::from_str(reply.trim_end()).expect("parse reload");
    assert!(matches!(response, ResponseSnapshot::Ok), "got {response:?}");

    let after = status(&sb.socket);
    assert_eq!(after.reload_count, 1, "the reload is counted");
    let last_reload = after.last_reload.expect("the reload is said");
    assert_eq!(last_reload.via, ReloadTriggerSnapshot::Ipc, "as `specter reload`'s");
    assert!(!last_reload.at.is_empty(), "stamped with a non-empty RFC 3339 wall-clock token");

    let exit = terminate(child);
    assert!(exit.success(), "clean exit; got {exit:?}");
}

// ---------- list round-trip ------------------------------------------

/// End-to-end `list`: spawn the daemon against a config carrying one enabled watch, one disabled
/// watch, and assert the response surfaces both rows alphabetically with the right `disabled` tag.
/// Pins the whole path a `list` takes, as [`status_round_trip`] does `status`'s.
#[test]
fn list_round_trip_alphabetic_with_disabled_rows() {
    let sb = Sandbox::new();
    // Anchor at the sandbox dir, which is there: the watch holds it in the step that attaches it.
    let config = format!(
        r#"
[[watch]]
name      = "zebra"
path      = "{anchor}"
actions   = [{{ exec = ["true"] }}]

[[watch]]
name      = "alpha_off"
path      = "{anchor}"
actions   = [{{ exec = ["true"] }}]
enabled   = false
"#,
        anchor = sb.dir.display(),
    );
    fs::write(&sb.config, &config).expect("write config");

    let child = spawn_specter(&sb, std::iter::empty::<&str>());
    assert!(wait_for_socket(&sb.socket, PATIENCE), "daemon never bound its socket");

    let rows = list(&sb.socket);
    assert_eq!(rows.len(), 2, "two rows declared");
    // BTreeMap-backed projection ⇒ alphabetic order: `alpha_off` (Toml-disabled) before `zebra`
    // (engine-attached).
    assert_eq!(rows[0].name, "alpha_off");
    assert_eq!(rows[0].disabled, Some(DisabledSourceSnapshot::Toml));
    assert_eq!(rows[1].name, "zebra");
    assert!(rows[1].disabled.is_none(), "attached row carries no disabled tag");

    let exit = terminate(child);
    assert!(exit.success(), "clean exit; got {exit:?}");
}

// ---------- show round-trip ------------------------------------------

/// End-to-end `show <name>` for an attached watch: its answer's `status`, and its name.
#[test]
fn show_round_trip_attached_watch() {
    let sb = Sandbox::new();
    let config = format!(
        r#"
[[watch]]
name      = "watched"
path      = "{anchor}"
actions   = [{{ exec = ["true"] }}]
"#,
        anchor = sb.dir.display(),
    );
    fs::write(&sb.config, &config).expect("write config");

    let child = spawn_specter(&sb, std::iter::empty::<&str>());
    assert!(wait_for_socket(&sb.socket, PATIENCE), "daemon never bound its socket");

    let line = one_shot(&sb.socket, r#"{"op":"show","name":"watched"}"#).expect("show request");
    let response: ResponseSnapshot = serde_json::from_str(line.trim_end()).expect("parse response");
    match response {
        ResponseSnapshot::Show(ShowResponseSnapshot::Attached { name }) => {
            assert_eq!(name, "watched");
        }
        other => panic!("expected an attached watch, got {other:?}"),
    }

    let exit = terminate(child);
    assert!(exit.success(), "clean exit; got {exit:?}");
}

// ---------- show client exits 1 on an unknown name -------------------

/// `specter show <unknown_name>` is refused as by every verb, on stderr with the code first, and
/// exits `1`, so operator shell scripts can chain `specter show foo && do-thing`; stdout stays empty,
/// so a script that reads the JSON reads none.
#[test]
fn show_client_unknown_name_exits_one() {
    let sb = Sandbox::new();
    let child = spawn_specter(&sb, std::iter::empty::<&str>());
    assert!(wait_for_socket(&sb.socket, PATIENCE), "daemon never bound its socket");

    let client = Command::new(env!("CARGO_BIN_EXE_specter"))
        .args(["show", "ghost", "-o", "json", "--socket"])
        .arg(&sb.socket)
        .output()
        .expect("spawn show client");

    assert_eq!(client.status.code(), Some(1), "got {:?}", client.status);
    let said = (String::from_utf8_lossy(&client.stdout), String::from_utf8_lossy(&client.stderr));
    assert_eq!(said, ("".into(), "specter show: unknown_watch: no watch named ghost\n".into()));

    let exit = terminate(child);
    assert!(exit.success(), "clean exit; got {exit:?}");
}

// ---------- a data verb whose reader has gone -------------------------

/// A data verb whose reader closes the pipe before it writes, as `head` does once it has enough,
/// exits `0` and says nothing: its reader stopped, and nothing failed.
#[test]
fn a_data_verb_whose_reader_has_gone_exits_zero() {
    let sb = Sandbox::new();
    let child = spawn_specter(&sb, std::iter::empty::<&str>());
    assert!(wait_for_socket(&sb.socket, PATIENCE), "daemon never bound its socket");

    let (reader, writer) = io::pipe().expect("a pipe");
    drop(reader);
    let client = Command::new(env!("CARGO_BIN_EXE_specter"))
        .args(["status", "--socket"])
        .arg(&sb.socket)
        .stdout(writer)
        .stderr(Stdio::piped())
        .output()
        .expect("spawn status client");
    let said = String::from_utf8_lossy(&client.stderr);
    assert_eq!((client.status.code(), &*said), (Some(0), ""));

    let exit = terminate(child);
    assert!(exit.success(), "clean exit; got {exit:?}");
}

// ---------- a client whose stream a test has open ---------------------

/// `specter <arguments>`, a `tail` or a `wait` of `sb`'s daemon, its stream open: what the daemon
/// says next is in it.
///
/// It connects through a relay, which hands its subscribe to the daemon and reads the answer, for
/// no screen says that a client has subscribed. Each line goes on to it as it comes. Its stream ends
/// with the daemon's, or once that has been silent for [`PATIENCE`], so no client outlasts its test.
fn spawn_client(sb: &Sandbox, arguments: &[&str]) -> Child {
    let dir = TempDir::new().expect("tempdir");
    let between = dir.path().join("between.sock");
    let listener = UnixListener::bind(&between).expect("bind the relay's socket");
    let client = Command::new(env!("CARGO_BIN_EXE_specter"))
        .args(arguments)
        .arg("--socket")
        .arg(&between)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn the client");
    let (opened, is_open) = mpsc::channel();
    let daemon = sb.socket.clone();
    thread::spawn(move || {
        let (mut client, _) = listener.accept().expect("accept the client");
        let mut request = String::new();
        BufReader::new(&client).read_line(&mut request).expect("read its subscribe");
        let lines = subscribe(&daemon, request.trim_end());
        opened.send(()).expect("the test waits for it");
        for line in iter::once(OK.to_owned()).chain(lines) {
            if writeln!(client, "{line}").is_err() {
                // It returned at the line before.
                return;
            }
        }
    });
    is_open.recv_timeout(PATIENCE).expect("the client subscribes");
    client
}

/// How `client` exits, and what it printed: on stdout, then on stderr.
fn await_client(client: Child) -> (Option<i32>, String) {
    let Output { status, stdout, stderr } = client.wait_with_output().expect("the client ends");
    let printed = [stdout, stderr].concat();
    (status.code(), String::from_utf8(printed).expect("a client prints text"))
}

// ---------- tail --filter unknown exits 2 (no daemon needed) --------

/// `tail --filter` naming no line's tag exits `2` before any connection attempt: the argument's parse
/// refuses it with every tag, the marker's own word among the refused. Its socket stands absent, so
/// a `tail` that took the word would fail to connect, not reach a daemon.
#[test]
fn tail_unknown_filter_exits_two() {
    let sb = Sandbox::new();
    let bin = env!("CARGO_BIN_EXE_specter");
    let out = Command::new(bin)
        .arg("tail")
        .arg("--socket")
        .arg(&sb.socket)
        .args(["--filter", "_missed"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("spawn tail client");
    assert_eq!(out.status.code(), Some(2), "unknown --filter must exit 2; got {:?}", out.status);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("invalid value '_missed' for '--filter <FILTER>'"),
        "stderr must explain the rejection: {stderr}"
    );
    assert!(stderr.contains("watch_fired"), "stderr must list the tags: {stderr}");
}

// ---------- a socket no daemon answers at ----------------------------

/// A verb whose socket is not there exits `1` and says which it tried, a streaming verb (`tail`) as
/// a one-shot one (`status`).
#[test]
fn a_verb_with_no_daemon_at_its_socket_exits_one_and_names_it() {
    let sb = Sandbox::new();
    for verb in ["tail", "status"] {
        let out = Command::new(env!("CARGO_BIN_EXE_specter"))
            .arg(verb)
            .arg("--socket")
            .arg(&sb.socket)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .unwrap_or_else(|e| panic!("spawn specter {verb}: {e}"));
        let said = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{verb}: {said}");
        let refused = format!("specter {verb}: cannot connect to {}", sb.socket.display());
        assert!(said.starts_with(&refused), "{said}");
    }
}

// ---------- tail -----------------------------------------------------

/// `tail` prints each line its `--filter` takes as it comes, under `-o json` as the daemon sends
/// it, and exits `0` as the daemon stops.
#[test]
fn a_tail_prints_each_line_as_it_comes_and_ends_with_its_daemon() {
    let sb = Sandbox::new();
    let anchor = watched_anchor(&sb);
    fs::write(&sb.config, one_watch_config("w", &anchor, 50)).expect("write config");
    let daemon = spawn_specter(&sb, std::iter::empty::<&str>());
    assert!(wait_for_idle(&sb.socket, PATIENCE), "the watch comes to rest");
    let mut tail = spawn_client(&sb, &["tail", "--filter", "watch_fired", "-o", "json"]);
    let mut fires = subscribe(&sb.socket, r#"{"op":"subscribe","tags":["watch_fired"]}"#);

    fs::write(anchor.join("change"), "x").expect("write into the tree");
    let printed = BufReader::new(tail.stdout.take().expect("a piped stdout"));
    let mut printed = printed.lines().map(|line| line.expect("tail prints text"));
    // Read while the stream goes on: a line that `tail` kept back would not come.
    assert_eq!(printed.next(), fires.next());

    let exit = terminate(daemon);
    assert!(exit.success(), "clean daemon exit; got {exit:?}");
    assert_eq!(printed.next(), None, "it prints no other line");
    assert_eq!(await_client(tail), (Some(0), String::new()));
}

// ---------- wait -----------------------------------------------------

/// A `wait` exits by what becomes of its watch, and says it: `124` once its time is over, and
/// nothing; `0` at a fire, or, under `--kind detach`, at the detach, whose line it prints as `tail`
/// does; `2` at a detach where it waits for a fire; and `1` where nothing has the name any more.
#[test]
fn a_wait_exits_by_what_becomes_of_its_watch() {
    let sb = Sandbox::new();
    let anchor = watched_anchor(&sb);
    fs::write(&sb.config, one_watch_config("w", &anchor, 50)).expect("write config");
    let daemon = spawn_specter(&sb, std::iter::empty::<&str>());
    assert!(wait_for_idle(&sb.socket, PATIENCE), "the watch comes to rest");

    let timed = spawn_client(&sb, &["wait", "w", "--timeout", "300ms"]);
    assert_eq!(await_client(timed), (Some(124), String::new()));

    let fired = spawn_client(&sb, &["wait", "w"]);
    fs::write(anchor.join("change"), "x").expect("write into the tree");
    let (status, printed) = await_client(fired);
    assert_eq!(status, Some(0), "{printed}");
    assert!(printed.ends_with("  info   watch_fired  watch=w  count=1\n"), "{printed}");

    // Its command is over, or the detach would say that one runs on.
    assert!(wait_for_idle(&sb.socket, PATIENCE), "the watch comes to rest");
    let [fire, detach] =
        ["fire", "detach"].map(|kind| spawn_client(&sb, &["wait", "w", "--kind", kind]));
    fs::write(&sb.config, "").expect("take the watch out of the config");
    ask(&sb.socket, r#"{"op":"reload"}"#);
    let (status, said) = await_client(fire);
    assert_eq!((status, &*said), (Some(2), "specter wait: w detached before it fired (removed)\n"));
    let (status, printed) = await_client(detach);
    assert_eq!(status, Some(0), "{printed}");
    assert!(printed.ends_with("  info   watch_detached  watch=w  reason=removed\n"), "{printed}");

    // Refused as it subscribes, so by itself: the relay waits for a stream.
    let gone = Command::new(env!("CARGO_BIN_EXE_specter"))
        .args(["wait", "w", "--socket"])
        .arg(&sb.socket)
        .output()
        .expect("spawn the wait");
    let said = String::from_utf8_lossy(&gone.stderr);
    let refused = "specter wait: unknown_watch: no watch named w\n";
    assert_eq!((gone.status.code(), &*said), (Some(1), refused));

    let exit = terminate(daemon);
    assert!(exit.success(), "clean daemon exit; got {exit:?}");
}

/// A `wait` on a dynamic watch goes on across an edit that replaces the watch, and returns at the
/// first fire of a match of the new one: a line about a match belongs to its dynamic watch's stream.
#[test]
fn a_wait_on_a_dynamic_watch_goes_on_across_an_edit_to_a_matchs_fire() {
    let sb = Sandbox::new();
    // As the disk has it, for a match is named by where it is.
    let tree = fs::canonicalize(&sb.dir).expect("the sandbox resolves").join("tree");
    fs::create_dir_all(tree.join("a")).expect("mkdir the match");
    let config = one_watch_config("logs", &tree.join("*"), 50);
    fs::write(&sb.config, &config).expect("write config");
    let daemon = spawn_specter(&sb, std::iter::empty::<&str>());
    assert!(wait_for_idle(&sb.socket, PATIENCE), "the watch and its match come to rest");
    let wait = spawn_client(&sb, &["wait", "logs"]);

    fs::write(&sb.config, config + "exclude = [\"*.tmp\"]\n").expect("edit the scan");
    ask(&sb.socket, r#"{"op":"reload"}"#);
    // A write before then would be no change to the new match, but part of what it first reads.
    assert!(wait_for_idle(&sb.socket, PATIENCE), "the new watch and its match come to rest");
    fs::write(tree.join("a/change"), "x").expect("write into the match");

    let (status, printed) = await_client(wait);
    assert_eq!(status, Some(0), "{printed}");
    let fired = format!("  info   watch_fired  watch=logs@{}  count=1\n", tree.join("a").display());
    assert!(printed.ends_with(&fired), "{printed}");

    let exit = terminate(daemon);
    assert!(exit.success(), "clean daemon exit; got {exit:?}");
}

// ---------- Disable / enable / reload integration ------------------
//
// Each test spawns the daemon against a config carrying one or two `[[watch]]` blocks, drives the
// operator-mutation verbs via raw IPC (`one_shot`) or as a subprocess client, and asserts the
// observable state changes through subsequent `status` snapshots.

// ---------- disable + enable cycle -----------------------------------

/// `disable foo` flips `status.watch_disabled_runtime` 0→1; a follow-up `enable foo` flips it back
/// to 0. The engine attaches foo initially (`status.attached_count=1`), the disable detaches it
/// (`attached_count=0`), the enable re-attaches it (`attached_count=1`).
#[test]
fn disable_then_enable_cycle_round_trips_through_status() {
    let sb = Sandbox::new();
    let anchor = watched_anchor(&sb);
    fs::write(&sb.config, one_watch_config("foo", &anchor, 50)).expect("write config");

    let child = spawn_specter(&sb, std::iter::empty::<&str>());
    assert!(wait_for_idle(&sb.socket, PATIENCE));

    // Initial state: foo attached, no runtime overrides.
    let initial = status(&sb.socket);
    assert_eq!(initial.attached_count, 1, "engine attached foo");
    assert_eq!(initial.watch_disabled_runtime, 0);

    // Disable.
    let reply = one_shot(&sb.socket, r#"{"op":"disable","name":"foo"}"#).expect("disable");
    let response: ResponseSnapshot = serde_json::from_str(reply.trim_end()).expect("parse disable");
    assert!(matches!(response, ResponseSnapshot::Ok), "got {response:?}");

    let post_disable = status(&sb.socket);
    assert_eq!(post_disable.watch_disabled_runtime, 1, "status reflects disable");
    assert_eq!(post_disable.attached_count, 0, "engine detached foo");

    // Enable.
    let reply = one_shot(&sb.socket, r#"{"op":"enable","name":"foo"}"#).expect("enable");
    let response: ResponseSnapshot = serde_json::from_str(reply.trim_end()).expect("parse enable");
    assert!(matches!(response, ResponseSnapshot::Ok), "got {response:?}");

    let post_enable = status(&sb.socket);
    assert_eq!(post_enable.watch_disabled_runtime, 0);
    assert_eq!(post_enable.attached_count, 1, "engine re-attached foo");

    let exit = terminate(child);
    assert!(exit.success(), "clean exit; got {exit:?}");
}

// ---------- what changed while a watch was off -----------------------

/// What changed while `disable` held a watch off runs nothing once `enable` has let it back: the
/// first run is on what changed since, a file each, as its count says.
#[test]
fn what_changed_while_a_watch_was_off_runs_nothing_once_it_is_on() {
    let sb = Sandbox::new();
    let anchor = watched_anchor(&sb);
    let config = one_watch_config("w", &anchor, 50) + "scope = \"per-stable-file\"\n";
    fs::write(&sb.config, config).expect("write config");
    let daemon = spawn_specter(&sb, std::iter::empty::<&str>());
    assert!(wait_for_idle(&sb.socket, PATIENCE), "the watch comes to rest");
    let mut fires = subscribe(&sb.socket, r#"{"op":"subscribe","tags":["watch_fired"]}"#);

    ask(&sb.socket, r#"{"op":"disable","name":"w"}"#);
    fs::write(anchor.join("early"), "x").expect("write into the tree");
    ask(&sb.socket, r#"{"op":"enable","name":"w"}"#);
    assert!(wait_for_idle(&sb.socket, PATIENCE), "the watch comes to rest");
    // Two files in one act: `early` run by itself would count one, and run with them three.
    let pair = sb.dir.join("pair");
    fs::create_dir(&pair).expect("mkdir beside the tree");
    for file in ["a", "b"] {
        fs::write(pair.join(file), "x").expect("write beside the tree");
    }
    fs::rename(&pair, anchor.join("pair")).expect("move the two into the tree");

    let fire = fires.next().expect("it fires");
    let fire: serde_json::Value = serde_json::from_str(&fire).expect("a line is JSON");
    assert_eq!(fire["count"], 2, "{fire}");

    let exit = terminate(daemon);
    assert!(exit.success(), "clean daemon exit; got {exit:?}");
}

// ---------- disable client exits 1 on unknown name -----------------

/// `specter disable <ghost>` invoked as a subprocess exits `1` with stderr carrying the structured
/// `unknown_watch:` prefix. Pins the client wiring (`lib.rs` dispatch → `ipc::client::disable::run`
/// → `connect::one_shot_unit`) end-to-end.
#[test]
fn disable_client_unknown_name_exits_one() {
    let sb = Sandbox::new();
    let child = spawn_specter(&sb, std::iter::empty::<&str>());
    assert!(wait_for_socket(&sb.socket, PATIENCE));

    let bin = env!("CARGO_BIN_EXE_specter");
    let output = Command::new(bin)
        .args(["disable", "ghost", "--socket"])
        .arg(&sb.socket)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("spawn disable client");
    assert_eq!(output.status.code(), Some(1), "unknown name must exit 1; got {:?}", output.status);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("unknown_watch"), "stderr must carry the structured code: {stderr}");

    let exit = terminate(child);
    assert!(exit.success(), "clean exit; got {exit:?}");
}

// ---------- enable of a block the file holds off ---------------------

/// Sequence:
/// 1. `disable foo` records a runtime override + detaches.
/// 2. Edit TOML to set `enabled = false` for foo, then reload. The reload keeps the override, for
///    the TOML still carries foo; held off by both, foo is counted once, as `disable`'s.
/// 3. `enable foo` clears the override but returns `Err { code: "disabled" }` — the runtime override
///    is gone, but the TOML keeps foo inactive, and foo is counted as the TOML's.
#[test]
fn enable_of_a_block_the_file_holds_off_clears_the_override_and_errs() {
    let sb = Sandbox::new();
    let anchor = watched_anchor(&sb);
    fs::write(&sb.config, one_watch_config("foo", &anchor, 50)).expect("write config v1");

    let child = spawn_specter(&sb, std::iter::empty::<&str>());
    assert!(wait_for_idle(&sb.socket, PATIENCE));

    // Step 1: disable.
    let reply = one_shot(&sb.socket, r#"{"op":"disable","name":"foo"}"#).expect("disable");
    let response: ResponseSnapshot = serde_json::from_str(reply.trim_end()).expect("parse disable");
    assert!(matches!(response, ResponseSnapshot::Ok));

    // Step 2: edit TOML to mark foo as enabled=false, then reload.
    let text_v2 = format!(
        r#"
[[watch]]
name      = "foo"
path      = "{}"
settle    = "50ms"
actions   = [{{ exec = ["true"] }}]
enabled   = false
"#,
        anchor.display(),
    );
    fs::write(&sb.config, &text_v2).expect("write config v2");
    let reply = one_shot(&sb.socket, r#"{"op":"reload"}"#).expect("reload");
    let response: ResponseSnapshot = serde_json::from_str(reply.trim_end()).expect("parse reload");
    assert!(matches!(response, ResponseSnapshot::Ok));

    let off = |by: &str| {
        let answer = status(&sb.socket);
        assert_eq!(answer.attached_count, 0, "foo is off, by {by}");
        (answer.watch_disabled_toml, answer.watch_disabled_runtime)
    };
    assert_eq!(off("both"), (0, 1), "the override stands over the file's word");

    // Step 3: enable returns disabled.
    let reply = one_shot(&sb.socket, r#"{"op":"enable","name":"foo"}"#).expect("enable");
    let response: ResponseSnapshot = serde_json::from_str(reply.trim_end()).expect("parse enable");
    match response {
        ResponseSnapshot::Err { code, error } => {
            assert_eq!(code, "disabled");
            assert!(!error.is_empty(), "Err carries a non-empty error message");
        }
        other => panic!("expected Err(disabled), got {other:?}"),
    }
    assert_eq!(off("the file"), (1, 0), "the override is let go");

    let exit = terminate(child);
    assert!(exit.success(), "clean exit; got {exit:?}");
}

// ---------- reload prune drops names absent from TOML ----------------

/// `disable foo`, then foo's block taken out of the file: the reload lets the override go with the
/// block, so a foo declared again is declared anew, and on.
#[test]
fn reload_prune_drops_the_override_when_its_name_leaves_toml() {
    let sb = Sandbox::new();
    let anchor = watched_anchor(&sb);
    let declared = one_watch_config("foo", &anchor, 50);
    fs::write(&sb.config, &declared).expect("write config v1");

    let child = spawn_specter(&sb, std::iter::empty::<&str>());
    assert!(wait_for_idle(&sb.socket, PATIENCE));

    let ask = |request: &str| {
        let reply = one_shot(&sb.socket, request).expect("the daemon answers");
        let response = serde_json::from_str::<ResponseSnapshot>(reply.trim_end()).expect("parse");
        assert!(matches!(response, ResponseSnapshot::Ok), "{request}: got {response:?}");
    };
    ask(r#"{"op":"disable","name":"foo"}"#);
    for config in ["", &declared] {
        fs::write(&sb.config, config).expect("rewrite the config");
        ask(r#"{"op":"reload"}"#);
    }

    let after = status(&sb.socket);
    assert_eq!((after.attached_count, after.watch_disabled_runtime), (1, 0), "foo is on");

    let exit = terminate(child);
    assert!(exit.success(), "clean exit; got {exit:?}");
}

// ---------- a reload attaches no watch `disable` holds off -----------

/// A watch `disable` holds off stays detached across a reload that edits its block: the watches the
/// reload steps leave it out.
#[test]
fn reload_filter_blocks_reattach_for_runtime_disabled_watch() {
    let sb = Sandbox::new();
    let anchor = watched_anchor(&sb);
    fs::write(&sb.config, one_watch_config("foo", &anchor, 50)).expect("write config v1");

    let child = spawn_specter(&sb, std::iter::empty::<&str>());
    assert!(wait_for_idle(&sb.socket, PATIENCE));

    let reply = one_shot(&sb.socket, r#"{"op":"disable","name":"foo"}"#).expect("disable");
    assert!(matches!(
        serde_json::from_str::<ResponseSnapshot>(reply.trim_end()).expect("parse"),
        ResponseSnapshot::Ok,
    ));

    // Edit the settle window, which a watch held is rebound to in place.
    fs::write(&sb.config, one_watch_config("foo", &anchor, 200)).expect("write config v2");
    let reply = one_shot(&sb.socket, r#"{"op":"reload"}"#).expect("reload");
    assert!(matches!(
        serde_json::from_str::<ResponseSnapshot>(reply.trim_end()).expect("parse"),
        ResponseSnapshot::Ok,
    ));

    let after = status(&sb.socket);
    assert_eq!(after.attached_count, 0, "foo stays detached across the reload");
    assert_eq!(
        after.watch_disabled_runtime, 1,
        "override survives — TOML still carries foo as active",
    );

    let exit = terminate(child);
    assert!(exit.success(), "clean exit; got {exit:?}");
}

// ---------- bounded shutdown under wedged subscribers ----------------

/// A SIGTERM ends the daemon within a bound though every place for a client is held by a subscriber
/// that has stopped reading: the daemon writes what a client takes at once, and waits on none.
#[test]
fn shutdown_with_wedged_subscribers_is_bounded() {
    // The bin's own `MAX_IPC_CONNS`, which is `pub(crate)`.
    const WEDGED_CLIENTS: usize = 8;

    let sb = Sandbox::new();
    let daemon = spawn_specter(&sb, std::iter::empty::<&str>());
    assert!(wait_for_socket(&sb.socket, PATIENCE));

    // Subscribers that finish their handshake and then stop reading take every place. The `Vec` keeps
    // every stream alive across the SIGTERM: one dropped would give its place back.
    let mut wedged: Vec<UnixStream> = Vec::with_capacity(WEDGED_CLIENTS);
    for index in 0..WEDGED_CLIENTS {
        let stream = UnixStream::connect(&sb.socket)
            .unwrap_or_else(|e| panic!("connect subscriber {index}: {e}"));
        stream.set_read_timeout(Some(Duration::from_secs(2))).expect("set_read_timeout");
        let mut writer = stream.try_clone().expect("try_clone for writer");
        writer
            .write_all(b"{\"op\":\"subscribe\"}\n")
            .unwrap_or_else(|e| panic!("send subscribe {index}: {e}"));
        // Read exactly the ack's line on a cloned reader; the original stream stays in `wedged` for
        // the rest of the test without ever consuming another byte off the socket.
        let mut reader = BufReader::new(stream.try_clone().expect("try_clone for reader"));
        let mut ack = String::new();
        reader.read_line(&mut ack).unwrap_or_else(|e| panic!("read ack {index}: {e}"));
        let value: serde_json::Value =
            serde_json::from_str(ack.trim_end()).expect("ack is valid JSON");
        assert_eq!(
            value.get("kind").and_then(serde_json::Value::as_str),
            Some("ok"),
            "subscriber {index} expected its ack; got {ack}",
        );
        wedged.push(stream);
    }

    let exit = terminate(daemon);
    assert!(exit.success(), "clean daemon exit; got {exit:?}");

    drop(wedged);
}
