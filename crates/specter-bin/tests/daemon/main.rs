//! The daemon whole: each test spawns the built `specter` against a sandbox of its own and drives
//! it through its socket (`ipc`) or its config file (`reload`), or reads its stderr (`log`).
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
/// joins after it, with headroom for a slow host.
const SHUTDOWN_DEADLINE: Duration = Duration::from_secs(8);

/// How often a wait reads what it waits on.
const POLL: Duration = Duration::from_millis(50);

/// One test's scratch directory: the config the daemon is handed, empty until a test writes one,
/// and the log and the socket it makes.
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
        let config = dir.join("specter.toml");
        let log = dir.join("specter.log");
        let socket = dir.join("specter.sock");
        fs::write(&config, "").expect("write empty config");
        Self { _temp_dir: temp_dir, dir, config, log, socket }
    }

    /// Full daemon log contents, for failure messages. A timeline-bearing assert that dumps the
    /// daemon's own log at panic time turns a flaky CI line into a self-contained diagnosis —
    /// re-running rarely reproduces what the log already recorded.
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
            .args(["--log-destination", "file"])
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

/// Wait until the daemon's socket file appears on disk. The bin's init order guarantees the socket
/// exists by the time the engine driver starts the main loop — `bind_socket_atomic` runs before
/// `run_initial_attach` in `App::run`.
fn wait_for_socket(socket: &Path, deadline: Duration) -> bool {
    let stop = Instant::now() + deadline;
    while Instant::now() < stop {
        if socket.exists() {
            // Belt-and-braces: confirm we can also actually connect. The daemon may have bound the
            // listener but not yet spawned the accept thread; one rapid connect-and-drop proves both.
            if let Ok(_stream) = UnixStream::connect(socket) {
                return true;
            }
        }
        thread::sleep(POLL);
    }
    false
}

/// Poll `log` until `predicate` matches the file's current contents, or `deadline` elapses. Returns
/// the matching contents on success, `None` on timeout.
fn wait_for_log<F: Fn(&str) -> bool>(
    log: &Path, predicate: F, deadline: Duration,
) -> Option<String> {
    let stop = Instant::now() + deadline;
    while Instant::now() < stop {
        if let Ok(contents) = fs::read_to_string(log)
            && predicate(&contents)
        {
            return Some(contents);
        }
        thread::sleep(POLL);
    }
    None
}

/// Wait for `child` to exit, polling at [`POLL`] up to [`SHUTDOWN_DEADLINE`]; past it, SIGKILL and
/// reap it, and answer `TimedOut`, so a hang reads `child did not exit on SIGTERM` rather than
/// blocking the test.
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
    Err(io::Error::new(io::ErrorKind::TimedOut, "child did not exit on SIGTERM"))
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

fn status(socket: &Path) -> StatusResponseSnapshot {
    let line = one_shot(socket, r#"{"op":"status"}"#).expect("status request");
    match serde_json::from_str(line.trim_end()).expect("parse status") {
        ResponseSnapshot::Status(s) => s,
        other => panic!("expected Status, got {other:?}"),
    }
}

/// Mirror of the bin's `StatusResponse` shape — defined here as a minimal `Deserialize` so the test
/// does not depend on the bin's `pub(crate)` types. Field order mirrors the projection's
/// `protocol::StatusResponse`; a rename or removal on the daemon side surfaces as a deserialization
/// failure at the integration boundary.
///
/// The last reload's two keys are read apart, each `None` where the wire omits it: the daemon sends
/// both after a reload and neither before one. A flattened `Option` of the pair would read a pair
/// it cannot parse, a trigger word it lacks among them, as no reload at all.
#[derive(Debug, Deserialize)]
struct StatusResponseSnapshot {
    uptime_secs: u64,
    start_wall: String,
    reload_count: u64,
    last_reload_at: Option<String>,
    last_reload_via: Option<ReloadTriggerSnapshot>,
    sub_total: usize,
    sub_disabled_toml: usize,
    sub_disabled_runtime: usize,
    profile_active: usize,
    discovery_active: usize,
    config_path: PathBuf,
    socket_path: PathBuf,
}

/// Mirror of the `ReloadTrigger` words: a word no variant here spells fails the parse.
#[derive(Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum ReloadTriggerSnapshot {
    Sighup,
    Auto,
    Ipc,
    Startup,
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

/// Minimal `ListResponse` mirror — just the rows, decoded loosely. Only the fields the integration
/// tests assert against are modelled; unknown wire fields are deserialized into `_` via `serde`'s
/// default deny-unknown-fields-off behaviour.
#[derive(Debug, Deserialize)]
struct ListResponseSnapshot {
    rows: Vec<ListRowSnapshot>,
}

#[derive(Debug, Deserialize)]
struct ListRowSnapshot {
    name: String,
    state: Option<String>,
    disabled: Option<DisabledSourceSnapshot>,
    /// The watch's number: a watch the daemon holds keeps it until it detaches.
    sub: Option<u64>,
}

/// Mirror of `DisabledSource`. Names + `snake_case` rename match the wire serialization.
#[derive(Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum DisabledSourceSnapshot {
    Runtime,
    Toml,
}

/// `ShowResponse`'s arms the tests read, internally tagged on `status`: an answer of another arm
/// fails the parse, which names it.
#[derive(Debug, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum ShowResponseSnapshot {
    Active { name: String },
    Unknown { name: String },
}
