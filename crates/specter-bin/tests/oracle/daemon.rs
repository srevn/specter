//! The scenarios the stepped world cannot hold — those that turn on the kernel's limits or on a
//! command that runs — as tests of the built daemon in real time, each in a sandbox of its own: the
//! tree it watches, its config, its socket and its log. A run is known by its stamp, the line its
//! command writes as it starts, saying what the watch's tree held then; a watch by what `show` says
//! of it. The log is printed when a test fails, and decides nothing.

mod anchor;
mod exit;
mod fifo;
mod limit;
mod quiet;
mod run;
mod settle;

use nix::errno::Errno;
use nix::fcntl::OFlag;
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use serde::Deserialize;
use specter_bin::testkit::world::Op;
use specter_core::ClassSet;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead as _, BufReader, Write as _};
use std::ops::Range;
use std::os::unix::fs::OpenOptionsExt as _;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime};
use tempfile::TempDir;

/// How long a test waits on the daemon before it calls the daemon stuck.
const PATIENCE: Duration = Duration::from_secs(30);

const POLL: Duration = Duration::from_millis(10);

/// The shortest quiet window [`Daemon::settles`] waits out: longer than a busy machine takes to hand
/// the daemon a change, so that a change made before the wait is seen inside it.
const QUIET: Duration = Duration::from_millis(500);

/// A test's sandbox before its daemon starts: the tree under `tree/`, and beside it what the daemon
/// is handed — each watch's command, the config, the socket — and what it leaves: the runs each
/// command stamps, the log.
pub(super) struct Sandbox {
    root: PathBuf,
    watches: Vec<Watch>,
    /// What `ulimit` is told before the daemon starts: an open-file limit, and which.
    ulimit: Option<String>,
    tmpdir: Option<&'static str>,
    own_group: bool,
    _dir: TempDir,
}

impl Sandbox {
    pub(super) fn new() -> Self {
        let dir = TempDir::new().expect("a scratch directory");
        let root = fs::canonicalize(dir.path()).expect("the scratch directory resolves");
        assert!(!root.to_string_lossy().contains('\''), "the scripts quote the root in ''");
        fs::create_dir(root.join("tree")).expect("the tree is made");
        fs::create_dir(root.join("runs")).expect("the runs' directory is made");
        Self { root, watches: Vec::new(), ulimit: None, tmpdir: None, own_group: false, _dir: dir }
    }

    /// The tree holds `op`'s result before the daemon starts.
    pub(super) fn with(self, op: &Op) -> Self {
        make(&self.root, op);
        self
    }

    pub(super) fn watch(mut self, watch: Watch) -> Self {
        self.watches.push(watch);
        self
    }

    /// Start the daemon under an open-file limit of `n`, soft and hard.
    pub(super) fn limit(mut self, n: u32) -> Self {
        self.ulimit = Some(format!("-n {n}"));
        self
    }

    /// Start the daemon under a soft open-file limit of `n`, its hard one the runner's.
    pub(super) fn soft_limit(mut self, n: u32) -> Self {
        self.ulimit = Some(format!("-S -n {n}"));
        self
    }

    /// Start the daemon with `TMPDIR` at `dir` in the tree, where its actuator writes each diff file.
    pub(super) const fn tmpdir(mut self, dir: &'static str) -> Self {
        self.tmpdir = Some(dir);
        self
    }

    /// Start the daemon at the head of a process group of its own. nextest gives each test one, and
    /// the daemon starts in it otherwise: a signal to the daemon's group would reach the test.
    pub(super) const fn own_group(mut self) -> Self {
        self.own_group = true;
        self
    }

    /// Start the daemon, and wait for its socket to be bound: the file alone, never a connection,
    /// so that a daemon a client would stop is not stopped by the wait.
    pub(super) fn start(self) -> Daemon {
        for watch in &self.watches {
            assert!(
                !watch.name.contains('/'),
                "{}: a watch's name names its runs' file",
                watch.name
            );
            if let Action::Stamp { then } = watch.action {
                let script = self.script(watch.name, then);
                fs::write(self.script_path(watch.name), script).expect("the script is written");
            }
        }
        let config = self.root.join("specter.toml");
        fs::write(&config, self.config()).expect("the config is written");
        let daemon = env!("CARGO_BIN_EXE_specter");
        let mut command = match &self.ulimit {
            Some(ulimit) => {
                let mut sh = Command::new("/bin/sh");
                sh.arg("-c").arg(format!(r#"ulimit {ulimit} && exec "$0" "$@""#)).arg(daemon);
                sh
            }
            None => Command::new(daemon),
        };
        command
            .args(["run", "--no-config-watch", "--log-level", "debug", "--log-destination", "file"])
            .arg("--config")
            .arg(&config)
            .arg("--socket")
            .arg(self.root.join("s.sock"))
            .arg("--log-path")
            .arg(self.root.join("specter.log"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(fs::File::create(self.root.join("stderr")).expect("the stderr file is made"));
        if let Some(dir) = self.tmpdir {
            command.env("TMPDIR", self.root.join("tree").join(dir));
        }
        if self.own_group {
            command.process_group(0);
        }
        let child = command.spawn().unwrap_or_else(|e| panic!("the daemon spawns: {e}"));
        let mut daemon = Daemon { child, sandbox: self };
        daemon.bound();
        daemon
    }

    /// One `[[watch]]` a watch, each running `/bin/sh` on its script, or the argv it was given.
    fn config(&self) -> String {
        self.watches.iter().map(|watch| self.table(watch)).collect::<Vec<_>>().join("\n")
    }

    fn table(&self, watch: &Watch) -> String {
        let argv = match watch.action {
            Action::Stamp { .. } => {
                vec![String::from("/bin/sh"), self.script_path(watch.name).display().to_string()]
            }
            Action::Exec(argv) => argv.iter().map(ToString::to_string).collect(),
        };
        let path = self.root.join("tree").join(watch.path);
        let mut lines = vec![
            String::from("[[watch]]"),
            format!("name = {}", json(&watch.name)),
            format!("path = {}", json(&path)),
            format!(r#"settle = "{}ms""#, watch.settle),
        ];
        lines.extend(watch.max_settle.map(|ms| format!(r#"max_settle = "{ms}ms""#)));
        lines.extend(watch.per_file.then(|| String::from(r#"scope = "per-stable-file""#)));
        lines.extend(watch.events.map(|events| {
            let names: Vec<&str> = [
                (ClassSet::STRUCTURE, "structure"),
                (ClassSet::CONTENT, "content"),
                (ClassSet::METADATA, "metadata"),
            ]
            .into_iter()
            .filter_map(|(class, name)| events.contains(class).then_some(name))
            .collect();
            format!("events = {}", json(&names))
        }));
        let timeout = watch.timeout.map_or_default(|ms| format!(r#", timeout = "{ms}ms""#));
        lines.push(format!("actions = [{{ exec = {}{timeout} }}]", json(&argv)));
        lines.join("\n") + "\n"
    }

    fn script_path(&self, name: &str) -> PathBuf {
        self.root.join(format!("{name}.sh"))
    }

    /// The stamp, then `then`, with `$TREE` the tree and `$RUNS` the watch's runs file: one line a
    /// run, listing the regular files under the watch's anchor with their sizes in name order, and
    /// the file a per-file run was handed.
    fn script(&self, name: &str, then: &str) -> String {
        let root = self.root.display();
        format!(
            r#"TREE='{root}/tree'
RUNS='{root}/runs/{name}'
held=$(cd "$SPECTER_ANCHOR" && find . -type f -exec wc -c {{}} + | while read -r size f; do
    [ "$f" = total ] || printf '%s\t%s\n' "${{f#./}}" "$size"
done | LC_ALL=C sort | tr '\t\n' '= ')
printf 'held {{%s}}%s\n' "${{held% }}" "${{SPECTER_RELATIVE_PATH:+ per-file[$SPECTER_RELATIVE_PATH]}}" >> "$RUNS"
{then}
"#
        )
    }
}

/// One `[[watch]]`, named for its path; `settle` 200 ms and the default `max_settle`, and a command
/// that stamps its run.
#[derive(Debug, Clone)]
pub(super) struct Watch {
    name: &'static str,
    path: &'static str,
    events: Option<ClassSet>,
    settle: u64,
    max_settle: Option<u64>,
    per_file: bool,
    action: Action,
    timeout: Option<u64>,
}

/// What a watch's command is.
#[derive(Debug, Clone)]
enum Action {
    /// The stamp, then the shell in `then`.
    Stamp { then: &'static str },
    /// This argv, and no stamp.
    Exec(&'static [&'static str]),
}

impl Watch {
    /// A watch at `path`, relative to the tree.
    pub(super) const fn at(path: &'static str) -> Self {
        Self {
            name: path,
            path,
            events: None,
            settle: 200,
            max_settle: None,
            per_file: false,
            action: Action::Stamp { then: "" },
            timeout: None,
        }
    }

    pub(super) const fn named(mut self, name: &'static str) -> Self {
        self.name = name;
        self
    }

    pub(super) const fn events(mut self, events: ClassSet) -> Self {
        self.events = Some(events);
        self
    }

    pub(super) const fn settle(mut self, ms: u64) -> Self {
        self.settle = ms;
        self
    }

    pub(super) const fn max_settle(mut self, ms: u64) -> Self {
        self.max_settle = Some(ms);
        self
    }

    pub(super) const fn per_file(mut self) -> Self {
        self.per_file = true;
        self
    }

    /// After its stamp, the command runs `sh`, where `$TREE` is the tree and `$RUNS` the watch's
    /// runs file, beside which the command may keep files of its own.
    pub(super) const fn then(mut self, sh: &'static str) -> Self {
        self.action = Action::Stamp { then: sh };
        self
    }

    /// The command is `argv`, and stamps nothing.
    pub(super) const fn exec(mut self, argv: &'static [&'static str]) -> Self {
        self.action = Action::Exec(argv);
        self
    }

    /// The command's `timeout`: the daemon stops it `ms` after it starts.
    pub(super) const fn timeout(mut self, ms: u64) -> Self {
        self.timeout = Some(ms);
        self
    }
}

/// The daemon, started; killed if a test ends without stopping it.
pub(super) struct Daemon {
    child: Child,
    sandbox: Sandbox,
}

/// What `show` says of a watch.
#[derive(Debug, Deserialize, PartialEq, Eq)]
pub(super) struct Shown {
    pub(super) state: String,
    pub(super) fire_count: u64,
    pub(super) dedup_suppressed_count: u64,
}

impl Shown {
    /// Whether no burst of the watch is in flight: it is idle, or waits for its anchor.
    pub(super) fn rests(&self) -> bool {
        matches!(self.state.as_str(), "idle" | "pending" | "parked")
    }
}

impl Daemon {
    /// The path of `rel` in the tree.
    pub(super) fn path(&self, rel: &str) -> PathBuf {
        self.sandbox.root.join("tree").join(rel)
    }

    /// Make `op` on the tree, now.
    pub(super) fn make(&self, op: &Op) {
        make(&self.sandbox.root, op);
    }

    /// What `show` says of the watch `name`, or nothing where the daemon does not answer: it closes
    /// the connection unanswered, or cannot be reached.
    pub(super) fn show(&self, name: &str) -> Option<Shown> {
        let mut stream = UnixStream::connect(self.sandbox.root.join("s.sock")).ok()?;
        stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
        let request = serde_json::json!({ "op": "show", "name": name });
        writeln!(stream, "{request}").ok()?;
        let mut line = String::new();
        match BufReader::new(stream).read_line(&mut line) {
            Ok(0) | Err(_) => None,
            Ok(_) => Some(
                serde_json::from_str(&line)
                    .unwrap_or_else(|e| panic!("show answers `{line}`: {e}")),
            ),
        }
    }

    /// Wait until `show` says of the watch `name` what `reached` asks, and return it.
    pub(super) fn until(&self, name: &str, reached: impl Fn(&Shown) -> bool) -> Shown {
        let deadline = Instant::now() + PATIENCE;
        loop {
            match self.show(name) {
                Some(shown) if reached(&shown) => return shown,
                last => assert!(
                    Instant::now() < deadline,
                    "{name} never got there; show says {last:?}\n{}",
                    self.log(),
                ),
            }
            thread::sleep(POLL);
        }
    }

    /// Wait until nothing moves for a quiet window — four times the longest `settle`, and no less
    /// than [`QUIET`]: every watch rests and none runs. A change made before the wait opens a burst
    /// well inside that window, and so ends the wait only once its runs have ended.
    pub(super) fn settles(&self) {
        let longest = self.sandbox.watches.iter().map(|w| w.settle).max().unwrap_or_default();
        let window = Duration::from_millis(4 * longest).max(QUIET);
        let deadline = Instant::now() + PATIENCE;
        let mut seen = self.moment();
        let mut since = Instant::now();
        while since.elapsed() < window {
            assert!(Instant::now() < deadline, "the daemon never settles\n{}", self.log());
            thread::sleep(POLL);
            let now = self.moment();
            if now != seen || !now.iter().all(|(shown, _)| shown.rests()) {
                (seen, since) = (now, Instant::now());
            }
        }
    }

    /// What `show` says of each watch, and how many runs each has stamped.
    fn moment(&self) -> Vec<(Shown, usize)> {
        let shown = |name| {
            self.show(name).unwrap_or_else(|| panic!("the daemon does not answer\n{}", self.log()))
        };
        self.sandbox.watches.iter().map(|w| (shown(w.name), self.runs(w.name).len())).collect()
    }

    /// The runs the watch `name` stamped, in the order they ran.
    pub(super) fn runs(&self, name: &str) -> Vec<String> {
        match fs::read_to_string(self.runs_file(name)) {
            Ok(runs) => runs.lines().map(String::from).collect(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(e) => panic!("the runs of {name} read: {e}"),
        }
    }

    /// The runs file of the watch `name`; its stamp is the last run's start.
    pub(super) fn runs_file(&self, name: &str) -> PathBuf {
        self.sandbox.root.join("runs").join(name)
    }

    /// `$RUNS.<what>`: a file the command of the watch `name` keeps beside its runs.
    pub(super) fn kept(&self, name: &str, what: &str) -> PathBuf {
        self.sandbox.root.join("runs").join(format!("{name}.{what}"))
    }

    /// The daemon's exit status, where it has exited.
    pub(super) fn exited(&mut self) -> Option<ExitStatus> {
        self.child.try_wait().expect("the daemon's status reads")
    }

    /// Wait until every watch is idle or the daemon exits, and say which: `idle`, or `exits` and
    /// its code. Called after a start, or after a change once its watch has left idle: `show` can
    /// answer idle before a change is stepped.
    pub(super) fn idles_or_exits(&mut self) -> String {
        let deadline = Instant::now() + PATIENCE;
        let mut idle = 0;
        while idle < self.sandbox.watches.len() {
            if let Some(status) = self.exited() {
                return format!("exits {}", status.code().map_or(-1, i32::from));
            }
            match self.show(self.sandbox.watches[idle].name) {
                Some(shown) if shown.state == "idle" => idle += 1,
                _ => thread::sleep(POLL),
            }
            assert!(
                Instant::now() < deadline,
                "the daemon neither idles nor exits\n{}",
                self.log()
            );
        }
        String::from("idle")
    }

    /// Stop the daemon, and answer what it did: each watch's runs, then where each rests and how
    /// often it ran — and was suppressed, where it was.
    pub(super) fn stop(mut self) -> Answer {
        let named = self.sandbox.watches.len() > 1;
        let mut lines = Vec::new();
        for watch in &self.sandbox.watches {
            let who = if named { format!("{} ", watch.name) } else { String::new() };
            let runs = self.runs(watch.name);
            lines.extend(runs.iter().zip(1..).map(|(run, k)| format!("{who}#{k} {run}")));
        }
        for watch in &self.sandbox.watches {
            let who = if named { format!(" {}", watch.name) } else { String::new() };
            let Shown { state, fire_count, dedup_suppressed_count } =
                self.until(watch.name, Shown::rests);
            let suppressed = match dedup_suppressed_count {
                0 => String::new(),
                n => format!("; suppressed {n}"),
            };
            lines.push(format!("end{who}: {state}; fired {fire_count}{suppressed}"));
        }
        let log = self.log();
        let status = self.terminate();
        assert!(status.success(), "the daemon stops cleanly: {status}\n{log}");
        Answer { lines, log }
    }

    /// Send the daemon SIGTERM and wait for it to exit.
    pub(super) fn terminate(&mut self) -> ExitStatus {
        kill(Pid::from_raw(self.child.id().cast_signed()), Signal::SIGTERM)
            .expect("the daemon is signalled");
        let deadline = Instant::now() + PATIENCE;
        loop {
            if let Some(status) = self.exited() {
                return status;
            }
            assert!(Instant::now() < deadline, "the daemon never exits\n{}", self.log());
            thread::sleep(POLL);
        }
    }

    /// Wait for the socket's file; a daemon that exits first fails the test.
    fn bound(&mut self) {
        let socket = self.sandbox.root.join("s.sock");
        let deadline = Instant::now() + PATIENCE;
        while !socket.exists() {
            if let Some(status) = self.exited() {
                panic!("the daemon exits before it binds: {status}\n{}", self.log());
            }
            assert!(Instant::now() < deadline, "the daemon never binds\n{}", self.log());
            thread::sleep(POLL);
        }
    }

    /// The tail of the daemon's log and what it wrote to stderr, for a failure's message.
    fn log(&self) -> String {
        let read =
            |name: &str| fs::read_to_string(self.sandbox.root.join(name)).unwrap_or_default();
        let log = read("specter.log");
        let lines: Vec<&str> = log.lines().collect();
        let tail = lines[lines.len().saturating_sub(200)..].join("\n");
        format!("stderr:\n{}\nlog, its last 200 lines:\n{tail}", read("stderr"))
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

/// What the daemon did: each watch's runs, each with what its tree held as it started, then where
/// each watch rests and how often it ran.
#[derive(Debug)]
pub(super) struct Answer {
    lines: Vec<String>,
    log: String,
}

impl Answer {
    /// Assert the answer is `pin`, read a line at a time with its indentation and blank lines
    /// dropped.
    pub(super) fn pins(&self, pin: &str) {
        let pin: Vec<&str> = pin.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
        assert_eq!(
            self.lines.join("\n"),
            pin.join("\n"),
            "the daemon's answer is not its pin\n{}",
            self.log,
        );
    }
}

/// Make `op` on the tree under `root`.
fn make(root: &Path, op: &Op) {
    op.apply(&root.join("tree")).unwrap_or_else(|e| panic!("{op:?} failed: {e}"));
}

/// `value` as JSON, which TOML reads the same for a string or a list of strings.
fn json(value: &(impl serde::Serialize + ?Sized)) -> String {
    serde_json::to_string(value).expect("a string or a list of strings serializes")
}

/// Whether the FIFO at `path` has a reader: a writer's non-blocking open of it fails with `ENXIO`
/// where it has none.
pub(super) fn has_reader(path: &Path) -> bool {
    match OpenOptions::new().write(true).custom_flags(OFlag::O_NONBLOCK.bits()).open(path) {
        Ok(_) => true,
        Err(e) if e.raw_os_error() == Some(Errno::ENXIO as i32) => false,
        Err(e) => panic!("a writer's open of {} fails otherwise: {e}", path.display()),
    }
}

/// Assert that `later` was stamped within `bounds` after `earlier`, both on the sandbox's volume,
/// whose stamps a kernel may keep by the tick. The gap is printed first, for the harness to show.
pub(super) fn stamped_after(earlier: &Path, later: &Path, bounds: Range<Duration>) {
    let stamp = |path: &Path| -> SystemTime {
        fs::metadata(path)
            .and_then(|meta| meta.modified())
            .unwrap_or_else(|e| panic!("{} has no stamp: {e}", path.display()))
    };
    let name =
        |path: &Path| path.file_name().expect("a stamped file").to_string_lossy().into_owned();
    let (earlier_name, later_name) = (name(earlier), name(later));
    let gap = stamp(later).duration_since(stamp(earlier)).unwrap_or_else(|e| {
        panic!("`{later_name}` was stamped {:?} before `{earlier_name}`", e.duration())
    });
    println!("`{later_name}` was stamped {gap:?} after `{earlier_name}`");
    assert!(bounds.contains(&gap), "`{later_name}` was stamped {gap:?} after `{earlier_name}`");
}
