//! The daemon whole: each test spawns the built `specter` against a sandbox of its own and drives
//! it through its socket (`ipc`) or its config file (`reload`), or reads its log (`log`).
//!
//! One daemon a test, in a process of its own, keeps apart what the daemon holds process-wide: its
//! signal handlers, which would receive another test's signals; its subscriber, which installs once
//! a process; its kqueue or inotify descriptors.

mod ipc;
mod log;
mod reload;

use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use serde::Deserialize;
use std::ffi::OsStr;
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

/// How long a test waits on the daemon — to bind its socket, to log a line — before it calls the
/// daemon stuck: generous, so a slow host's cold start passes.
const PATIENCE: Duration = Duration::from_secs(10);

/// How long a daemon may take to exit on SIGTERM: the actuator's 5 s grace for its children and the
/// join after it, with headroom for a slow host.
const SHUTDOWN_DEADLINE: Duration = Duration::from_secs(8);

/// How often a wait reads what it waits on.
const POLL: Duration = Duration::from_millis(50);

/// One test's scratch directory: the config the daemon is handed, empty until a test writes one, in
/// a directory of its own, `etc`, and the log and the socket the daemon makes beside it. A test that
/// removes, renames or fills the config's directory leaves the daemon's own files alone.
struct Sandbox {
    _temp_dir: TempDir,
    dir: PathBuf,
    config: PathBuf,
    log: PathBuf,
    socket: PathBuf,
}

impl Sandbox {
    fn new() -> Self {
        let temp_dir = TempDir::new().expect("tempdir");
        let dir = temp_dir.path().to_path_buf();
        let etc = dir.join("etc");
        let config = etc.join("specter.toml");
        let log = dir.join("specter.log");
        let socket = dir.join("specter.sock");
        fs::create_dir(&etc).expect("mkdir the config's directory");
        fs::write(&config, "").expect("write empty config");
        Self { _temp_dir: temp_dir, dir, config, log, socket }
    }

    /// The daemon's log so far, empty before the daemon makes it. A timeline-bearing assert that
    /// dumps it at panic time turns a flaky CI line into a self-contained diagnosis — re-running
    /// rarely reproduces what the log already recorded.
    fn log_contents(&self) -> String {
        fs::read_to_string(&self.log).unwrap_or_default()
    }
}

/// Make a fresh subdirectory under the sandbox dir that the daemon does not itself write to — the
/// right anchor for a watch that must observe operator-driven touches without noise from the daemon's
/// own logging or socket bookkeeping.
fn watched_anchor(sb: &Sandbox) -> PathBuf {
    let anchor = sb.dir.join("watched");
    fs::create_dir_all(&anchor).expect("mkdir watched anchor");
    anchor
}

/// Construct a TOML config string with one `[[watch]]` whose anchor is `anchor` and whose settle is
/// `settle_millis`. Single-source so the per-test TOML strings stay consistent.
fn one_watch_config(name: &str, anchor: &Path, settle_millis: u32) -> String {
    format!(
        r#"
[[watch]]
name      = "{name}"
path      = "{anchor}"
settle    = "{settle_millis}ms"
actions   = [{{ exec = ["true"] }}]
"#,
        anchor = anchor.display(),
    )
}

/// Kill-on-drop guard for a spawned daemon. A failing assert unwinds the test before its
/// `terminate(...)` call, and `std::process::Child` does nothing on drop — the unwind would orphan
/// a live daemon on the machine. The guard SIGKILLs and reaps the child on drop instead; the orderly
/// paths defuse it by taking the child out ([`Self::take`], `terminate`'s entry) or by observing
/// the exit first ([`Self::child_mut`] + `await_exit`, after which the drop's `try_wait` sees a
/// reaped child and skips the kill).
struct Daemon(Option<Child>);

impl Daemon {
    /// The live child, for tests that drive the daemon's lifecycle directly (manual signals,
    /// natural-exit observation). The guard stays armed.
    const fn child_mut(&mut self) -> &mut Child {
        self.0.as_mut().expect("daemon child already taken")
    }

    /// Defuse the guard and hand the child to the caller.
    fn take(mut self) -> Child {
        self.0.take().expect("daemon child already taken")
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let Some(mut child) = self.0.take() else {
            return;
        };
        // Kill only a still-running child: after a reap the pid may be recycled, and SIGKILLing a
        // recycled pid would hit an unrelated process.
        if matches!(child.try_wait(), Ok(None)) {
            let _ = kill(Pid::from_raw(child.id().cast_signed()), Signal::SIGKILL);
        }
        let _ = child.wait();
    }
}

/// Spawn the workspace's `specter` binary against `sb`, with any `extra` args (e.g.
/// `--no-config-watch`). `--socket sb.socket` pins the daemon's bind path inside the per-test
/// sandbox, so concurrent nextest runs never collide on the shared per-platform convention path.
///
/// `env_remove("SPECTER_NO_CONFIG_WATCH")` defends against a test runner that already exports the
/// env var — every test must control the auto-reload state via its `extra` argv slice, not via
/// inherited env.
fn spawn_specter<I, S>(sb: &Sandbox, extra: I) -> Daemon
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let bin = env!("CARGO_BIN_EXE_specter");
    Daemon(Some(
        Command::new(bin)
            .arg("run")
            .arg("--config")
            .arg(&sb.config)
            .arg("--socket")
            .arg(&sb.socket)
            .arg("--log-path")
            .arg(&sb.log)
            .args(["--log-level", "info"])
            .args(extra)
            .env_remove("SPECTER_NO_CONFIG_WATCH")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap_or_else(|e| panic!("spawn specter: {e}")),
    ))
}

/// Wait until the daemon's socket takes a connection, or `deadline` elapses.
fn wait_for_socket(socket: &Path, deadline: Duration) -> bool {
    let stop = Instant::now() + deadline;
    while Instant::now() < stop {
        if UnixStream::connect(socket).is_ok() {
            return true;
        }
        thread::sleep(POLL);
    }
    false
}

/// Wait for `child` to exit, polling at [`POLL`] up to [`SHUTDOWN_DEADLINE`]; past it, SIGKILL and
/// reap it, and answer `TimedOut`, so a hang reads `child did not exit` rather than blocking the
/// test.
fn await_exit(child: &mut Child) -> io::Result<ExitStatus> {
    let stop = Instant::now() + SHUTDOWN_DEADLINE;
    while Instant::now() < stop {
        match child.try_wait()? {
            Some(s) => return Ok(s),
            None => thread::sleep(POLL),
        }
    }
    let pid = Pid::from_raw(child.id().cast_signed());
    let _ = kill(pid, Signal::SIGKILL);
    let _ = child.wait();
    Err(io::Error::new(io::ErrorKind::TimedOut, "child did not exit"))
}

/// SIGTERM the daemon and await clean exit. Defuses the kill-on-drop guard: from here the child is
/// either reaped by `await_exit`'s happy path or SIGKILL-reaped by its timeout path.
fn terminate(daemon: Daemon) -> ExitStatus {
    let mut child = daemon.take();
    let pid = Pid::from_raw(child.id().cast_signed());
    kill(pid, Signal::SIGTERM).expect("SIGTERM");
    await_exit(&mut child).expect("clean exit on SIGTERM")
}

/// Send one request on a connection of its own and read its answer. The daemon answers a request
/// once its work is done, so a request sent after the answer sees that work.
fn one_shot(socket: &Path, request: &str) -> io::Result<String> {
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    stream.write_all(request.as_bytes())?;
    if !request.ends_with('\n') {
        stream.write_all(b"\n")?;
    }
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    Ok(line)
}

/// The daemon's answer once what was asked is done, a subscribe's ack among them.
const OK: &str = r#"{"kind":"ok"}"#;

/// Ask what `request` says, and assert that it is done.
#[track_caller]
fn ask(socket: &Path, request: &str) {
    let answer = one_shot(socket, request).expect("the daemon answers");
    assert_eq!(answer.trim_end(), OK, "{request}");
}

/// The stream that `request` opens, its ack read: a line said from here on is in it. It ends with
/// the daemon.
fn subscribe(socket: &Path, request: &str) -> impl Iterator<Item = String> + use<> {
    let mut stream = UnixStream::connect(socket).expect("connect");
    stream.set_read_timeout(Some(PATIENCE)).expect("set_read_timeout");
    writeln!(stream, "{request}").expect("subscribe");
    let mut lines = BufReader::new(stream).lines().map(|line| line.expect("a line"));
    assert_eq!(lines.next().as_deref(), Some(OK), "{request}");
    lines
}

fn status(socket: &Path) -> StatusResponseSnapshot {
    let line = one_shot(socket, r#"{"op":"status"}"#).expect("status request");
    match serde_json::from_str(line.trim_end()).expect("parse status") {
        ResponseSnapshot::Status(s) => s,
        other => panic!("expected Status, got {other:?}"),
    }
}

fn list(socket: &Path) -> Vec<ListRowSnapshot> {
    let line = one_shot(socket, r#"{"op":"list"}"#).expect("list request");
    match serde_json::from_str(line.trim_end()).expect("parse list") {
        ResponseSnapshot::List(ListResponseSnapshot { rows }) => rows,
        other => panic!("expected List, got {other:?}"),
    }
}

/// Poll `status` until its answer holds `predicate`, or `deadline` elapses. Returns the answer that
/// held, `None` on timeout.
fn poll_status_until<F: Fn(&StatusResponseSnapshot) -> bool>(
    socket: &Path, predicate: F, deadline: Duration,
) -> Option<StatusResponseSnapshot> {
    let stop = Instant::now() + deadline;
    while Instant::now() < stop {
        let answer = status(socket);
        if predicate(&answer) {
            return Some(answer);
        }
        thread::sleep(POLL);
    }
    None
}

/// Poll `list` until its rows match a predicate, or timeout — for a state the daemon reaches through
/// its own ticks, such as a match's Seed pinning. A request that fails is sent again, so it waits
/// for a daemon just spawned to bind its socket too.
fn poll_list_until<F: Fn(&[ListRowSnapshot]) -> bool>(
    socket: &Path, predicate: F, deadline: Duration,
) -> Option<Vec<ListRowSnapshot>> {
    let stop = Instant::now() + deadline;
    while Instant::now() < stop {
        if let Ok(line) = one_shot(socket, r#"{"op":"list"}"#)
            && let Ok(ResponseSnapshot::List(list)) =
                serde_json::from_str::<ResponseSnapshot>(line.trim_end())
            && predicate(&list.rows)
        {
            return Some(list.rows);
        }
        thread::sleep(POLL);
    }
    None
}

/// Wait until every watch reads `idle` in `list`: its Seed pinned, its anchor watched, so a write
/// from here is a change it fires on. What was asked or written before the wait is done by then:
/// each answer knows of it (`EngineDriver::serve_clients`).
fn wait_for_idle(socket: &Path, deadline: Duration) -> bool {
    poll_list_until(
        socket,
        |rows| rows.iter().all(|r| r.state.as_deref() == Some("idle")),
        deadline,
    )
    .is_some()
}

/// Mirror of the bin's `StatusResponse` shape — defined here as a minimal `Deserialize` so the test
/// does not depend on the bin's `pub(crate)` types. Field order mirrors the projection's
/// `protocol::StatusResponse`; a rename or removal on the daemon side surfaces as a deserialization
/// failure at the integration boundary.
///
/// A key read into an `Option` is the exception: one the daemon no longer sends reads as `null`, so
/// a test asks for its value.
#[derive(Debug, Deserialize)]
struct StatusResponseSnapshot {
    uptime_secs: u64,
    start_wall: String,
    reload_count: u64,
    last_reload: Option<LastReloadSnapshot>,
    attached_count: usize,
    dynamic_attached: usize,
    watch_disabled_toml: usize,
    watch_disabled_runtime: usize,
    watch_active: usize,
    config_path: PathBuf,
    config_refused: Option<LastRefusalSnapshot>,
    socket_path: PathBuf,
}

#[derive(Debug, Deserialize)]
struct LastReloadSnapshot {
    at: String,
    via: ReloadTriggerSnapshot,
}

/// How many mistakes the last reload refused the config for.
#[derive(Debug, Deserialize)]
struct LastRefusalSnapshot {
    count: usize,
}

/// Mirror of the `ReloadTrigger` words: a word no variant here spells fails the parse.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum ReloadTriggerSnapshot {
    Sighup,
    Auto,
    Ipc,
}

/// `ResponsePayload`'s kinds the tests read, internally tagged on `kind`: an answer of another kind
/// fails the parse, which names it.
#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum ResponseSnapshot {
    Ok,
    Status(StatusResponseSnapshot),
    List(ListResponseSnapshot),
    Show(ShowResponseSnapshot),
    Err { code: String, error: String },
}

/// What the tests read of a `ListResponse`: serde passes a key that no field here names.
#[derive(Debug, Deserialize)]
struct ListResponseSnapshot {
    rows: Vec<ListRowSnapshot>,
}

#[derive(Debug, Deserialize)]
struct ListRowSnapshot {
    name: String,
    state: Option<String>,
    disabled: Option<DisabledSourceSnapshot>,
}

/// Mirror of `DisabledSource`. Names + `snake_case` rename match the wire serialization.
#[derive(Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum DisabledSourceSnapshot {
    Runtime,
    Toml,
}

/// `ShowResponse`'s statuses the tests read, internally tagged on `status`: an answer of another
/// fails the parse, which names it.
#[derive(Debug, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum ShowResponseSnapshot {
    Attached { name: String },
}
