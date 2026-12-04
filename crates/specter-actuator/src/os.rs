//! Production [`Spawner`] and [`Child`]: `std::process::Command` starts each process at the head of
//! a process group of its own; the process is then waited on by its pid, and signalled as its group.

use crate::spawner::{Child, Spawner, StageSpec};
use nix::errno::Errno;
use nix::sys::resource::{Resource, getrlimit, rlim_t, setrlimit};
use nix::sys::signal::{Signal, killpg};
use specter_core::{EffectOutcome, Termination};
use std::io;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};

/// The most descriptors the actuator holds at once: one spawn's, a pipe's stage at its widest. The
/// controller spawns one step at a time, and a step holds none in the daemon once spawned.
pub const SPAWN_DESCRIPTORS: usize = 6;

/// Production `Spawner`.
///
/// cwd is passed to `Command::current_dir` and validated at spawn time: a cwd the child cannot enter
/// fails the spawn with an `io::Error`.
#[derive(Debug)]
pub(crate) struct OsSpawner {
    /// The soft open-file limit a command is started with, where the daemon's own is not the one it
    /// was started with: the daemon raises its own for its watcher's descriptors, and a command that
    /// sizes a table by the limit, or `select`s, starts with what the daemon found.
    pub(crate) open_file_limit: Option<rlim_t>,
}

impl Spawner for OsSpawner {
    fn spawn(&self, stages: &[StageSpec<'_>], cwd: &Path) -> io::Result<Vec<Box<dyn Child>>> {
        // A link is made just before the stage that writes into it, so the parent holds at most one
        // link's two ends at a time, however deep the pipe — the kqueue watcher already holds a
        // descriptor per watched directory. Each end moves into the `Command` that takes it and
        // closes in the parent when that `Command` drops, at the end of its iteration or on an early
        // return: the parent keeps no copy of a write end, so it never holds a reader's input open.
        // Both ends are close-on-exec, as std opens every descriptor (`CommandExt::exec`): a child's
        // dup2 onto its fd 0 or 1 clears the flag there only, and the parent's end keeps it.
        let mut children: Vec<Box<dyn Child>> = Vec::with_capacity(stages.len());
        let mut link: Option<io::PipeReader> = None;
        for (idx, stage) in stages.iter().enumerate() {
            let mut cmd = build_command(stage, cwd, self.open_file_limit);
            if let Some(read) = link.take() {
                cmd.stdin(read);
            }
            if idx + 1 < stages.len() {
                let (read, write) = io::pipe().inspect_err(|_| rollback(&children))?;
                cmd.stdout(write);
                link = Some(read);
            }
            let child = cmd.spawn().inspect_err(|_| rollback(&children))?;
            children.push(Box::new(OsChild { pid: child.id() }));
        }
        Ok(children)
    }
}

/// The [`Command`] every child is spawned from: at the head of a process group of its own, with
/// stdin, stdout and stderr on `/dev/null`, and its soft open-file limit set back to
/// `open_file_limit` where one is given.
///
/// The group is what [`OsChild`] signals: the command and every process it started that stays in
/// it. One that leaves (`setsid`, a shell's `set -m`) is reached by nothing, nor, under launchd, is
/// any command once the daemon dies outright: launchd stops what is left in a dead job's own group,
/// where systemd stops the service's whole cgroup. A signal the command sends its own group, `kill
/// 0`, reaches neither the daemon nor another command, and a terminal's Ctrl-C reaches the daemon
/// alone, whose shutdown stops every command.
///
/// Specter keeps nothing a command prints — an inherited fd would interleave its bytes with the
/// daemon's own lines and with every other command's — so a command that keeps its output routes it
/// itself. [`OsSpawner::spawn`] rewires only a pipe's interior links. `Command` inherits all three
/// by default: a line dropped here hands the child the daemon's own fd, its terminal or its log.
///
/// The environment is additive: the daemon's own, with the resolver's `SPECTER_*` variables over
/// it, each shadowing one of its name. `env_clear()` would strip `PATH`, `HOME` and `LANG` from a
/// command whose action sets no variable of its own, where a `["/bin/sh", "-c", …]` runs other
/// binaries by name. The child inherits every variable the daemon was started with, credentials
/// included: a supervisor's environment is scrubbed before it starts the daemon.
fn build_command(stage: &StageSpec<'_>, cwd: &Path, open_file_limit: Option<rlim_t>) -> Command {
    let mut cmd = Command::new(&stage.program);
    cmd.args(&stage.args)
        .envs(stage.env.iter().map(|e| (e.key, e.value.as_ref())))
        .current_dir(cwd)
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // The hook runs in the child once its descriptors are arranged, before its exec. std spawns a
    // command with no hook through `posix_spawn`, which on macOS fails `EBADF` once the parent holds
    // more than `OPEN_MAX` (10 240) descriptors, as a kqueue watcher over a large tree does; fork
    // and exec have no such cap, so there a hook is installed whatever it sets.
    if cfg!(target_os = "macos") || open_file_limit.is_some() {
        // SAFETY: the hook makes two syscalls and allocates nothing, so it may run between a fork
        // and an exec while another thread of the parent holds a lock.
        #[allow(unsafe_code)]
        unsafe {
            cmd.pre_exec(move || open_file_limit.map_or(Ok(()), set_open_file_limit));
        }
    }
    cmd
}

/// Set the soft open-file limit to `soft`. The hard one is read here, not carried from the daemon's
/// start: FreeBSD clamps it to `kern.maxfilesperproc` when the daemon raises its soft one, and an
/// unprivileged process may not raise it back.
fn set_open_file_limit(soft: rlim_t) -> io::Result<()> {
    let (_, hard) = getrlimit(Resource::RLIMIT_NOFILE)?;
    setrlimit(Resource::RLIMIT_NOFILE, soft, hard).map_err(io::Error::from)
}

/// Kills and reaps every process a spawn that failed at a later stage had started, so none is left
/// a zombie: none became a stage, and nothing else holds them. Errors are logged and swallowed —
/// the caller is already returning an `io::Error`, and a second-order failure here doesn't change
/// the outcome.
fn rollback(children: &[Box<dyn Child>]) {
    for child in children {
        if let Err(e) = child.signal_kill() {
            tracing::warn!(pid = child.pid(), ?e, "spawn rollback: SIGKILL failed");
        }
        if let Err(e) = child.wait() {
            tracing::warn!(pid = child.pid(), ?e, "spawn rollback: wait failed");
        }
    }
}

/// A process the daemon spawned, by its pid alone, which is also the id of the group it leads.
/// `std::process::Child` waits through `&mut self`, which would split the handle that waits from
/// those that signal: it is let go at the spawn, where it has no `Drop` to kill or reap.
struct OsChild {
    pid: u32,
}

impl Child for OsChild {
    fn pid(&self) -> u32 {
        self.pid
    }

    fn wait(&self) -> io::Result<EffectOutcome> {
        // The status is read as std reads it: nix's `waitpid` decodes it into its own `Signal`, which
        // names no real-time signal, so a process one killed would be reaped and answered `EINVAL`.
        let pid = pid_from_u32(self.pid).as_raw();
        let mut status: libc::c_int = 0;
        loop {
            // SAFETY: the call writes `status`, a local, and waits on this daemon's own child.
            #[allow(unsafe_code)]
            let reaped = unsafe { libc::waitpid(pid, &raw mut status, 0) };
            if reaped != -1 {
                break;
            }
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
        let status = ExitStatus::from_raw(status);
        Ok(if status.success() {
            EffectOutcome::Ok
        } else if let Some(sig) = status.signal() {
            EffectOutcome::Failed(Termination::Signal(sig))
        } else {
            // Non-signal Unix exit always carries a code; the `None` arm is a defensive fallback,
            // not a reachable state.
            match status.code() {
                Some(c) => EffectOutcome::Failed(Termination::Exit(c)),
                None => EffectOutcome::Failed(Termination::Internal),
            }
        })
    }

    fn signal_term(&self) -> io::Result<()> {
        signal_group(self.pid, Signal::SIGTERM)
    }

    fn signal_kill(&self) -> io::Result<()> {
        signal_group(self.pid, Signal::SIGKILL)
    }
}

/// `std::process::Child::id()` returns a `u32` to surface the kernel's unsigned PID-slot encoding
/// faithfully; POSIX `pid_t` and `nix::unistd::Pid` are signed 32-bit. The conversion is total in
/// practice — Linux's `pid_max` defaults to 4 M (configurable to a kernel-side cap below `i32::MAX`);
/// macOS caps lower still — so a `pid > i32::MAX` would indicate kernel state corruption rather than
/// a representable value. `try_from(...).expect(...)` makes that invariant a load-bearing assertion
/// instead of a silent wrap.
fn pid_from_u32(pid: u32) -> nix::unistd::Pid {
    nix::unistd::Pid::from_raw(i32::try_from(pid).expect("kernel pid_max is well below i32::MAX"))
}

/// Sends `sig` to the group `pid` leads; a group already gone is no error. `EPERM` is a group with
/// no member the daemon may signal — on macOS also one whose every member has exited unreaped, as a
/// stage's own process has in the instant before its wait reaps it: xnu skips a zombie
/// (`bsd/kern/kern_sig.c killpg1`), where Linux and FreeBSD count it signalled and answer `0`
/// (`kernel/signal.c __kill_pgrp_info`, `sys/kern/kern_sig.c killpg1`).
fn signal_group(pid: u32, sig: Signal) -> io::Result<()> {
    match killpg(pid_from_u32(pid), sig) {
        Ok(()) | Err(Errno::ESRCH) => Ok(()),
        Err(e) => Err(io::Error::from(e)),
    }
}

#[cfg(test)]
mod tests {
    mod child {
        //! A real child, waited on by its pid and signalled as its group.

        use super::super::*;
        use crate::testkit::{in_time, stage};
        use nix::sys::wait::{WaitPidFlag, waitpid};
        use std::thread;
        use std::time::{Duration, Instant};

        /// A child killed and waited on is reaped: the wait answers the kill, and no child of that
        /// number is left to wait on.
        #[test]
        fn a_child_killed_and_waited_on_is_reaped() {
            let children = OsSpawner { open_file_limit: None }
                .spawn(&[stage(&["/bin/sleep", "30"])], Path::new("/tmp"))
                .expect("spawn /bin/sleep");
            let child = &children[0];
            child.signal_kill().expect("SIGKILL");
            assert_eq!(child.wait().expect("wait"), EffectOutcome::Failed(Termination::Signal(9)));
            assert_eq!(
                waitpid(pid_from_u32(child.pid()), Some(WaitPidFlag::WNOHANG)),
                Err(Errno::ECHILD),
                "the wait reaped it",
            );
        }

        /// A pipe's first stage, a shell whose `sleep` holds the link's write end, is sent SIGTERM:
        /// the shell and its `sleep` end together, so the second stage reads to the end of its input
        /// and exits 0. Sent to the shell's pid alone, the signal would leave the `sleep` holding
        /// the link for its 30 s; sent to a group the whole pipe shared, it would stop the reader
        /// too.
        #[test]
        fn a_stop_reaches_what_the_stage_started_and_no_other_stage() {
            let dir = tempfile::tempdir().expect("a scratch directory");
            let forked = dir.path().join("forked");
            let shell = r#"sleep 30 & : > "$0"; wait"#;
            let stages = [
                stage(&["/bin/sh", "-c", shell, forked.to_str().expect("a UTF-8 path")]),
                stage(&["/bin/cat"]),
            ];
            let children = OsSpawner { open_file_limit: None }
                .spawn(&stages, Path::new("/tmp"))
                .expect("spawn");
            // A stop before the shell forks its `sleep` would end the shell and the link with it,
            // so the reader would drain whatever the signal reached.
            let deadline = Instant::now() + Duration::from_secs(5);
            while !forked.exists() {
                assert!(Instant::now() < deadline, "the shell forks its sleep");
                thread::sleep(Duration::from_millis(10));
            }
            children[0].signal_term().expect("SIGTERM");
            let ended = in_time(move || {
                children.iter().map(|child| child.wait().expect("wait")).collect::<Vec<_>>()
            });
            assert_eq!(ended, [EffectOutcome::Failed(Termination::Signal(15)), EffectOutcome::Ok]);
        }
    }

    mod pipe {
        //! Real fork+exec exercise for [`OsSpawner::spawn`] over a pipe's stages: the `pipe(2)` +
        //! CLOEXEC fd plumbing, the descriptors a spawn holds, the SIGPIPE chain across real
        //! children, and the partial-spawn rollback that reaps stages 0..K when stage K's exec fails.
        //! Each stage is waited on in turn; a pipe's fold is `crate::pipe`'s, tested there over the
        //! mock.

        use super::super::*;
        use crate::testkit::stage;
        use std::time::{Duration, Instant};

        /// Two real stages wired stdout→stdin: `echo hello | cat`. Both run to their end, `cat`
        /// reading to the end of its input, which comes once `echo` exits and the parent holds no
        /// copy of the link's write end.
        #[test]
        fn pipe_echo_then_cat_completes_ok() {
            let stages = [stage(&["/bin/echo", "hello"]), stage(&["/bin/cat"])];
            let children = OsSpawner { open_file_limit: None }
                .spawn(&stages, Path::new("/tmp"))
                .expect("spawn");
            assert_eq!(children.len(), 2);
            for child in &children {
                assert_eq!(child.wait().expect("wait"), EffectOutcome::Ok);
            }
        }

        /// A spawn holds no more than [`SPAWN_DESCRIPTORS`] at once: a pipe of three stages spawns
        /// with that many free, and fails with none.
        #[test]
        fn a_pipe_spawns_with_its_descriptors_free() {
            let (_, hard) = getrlimit(Resource::RLIMIT_NOFILE).expect("getrlimit");
            setrlimit(Resource::RLIMIT_NOFILE, 128, hard).expect("setrlimit");
            let spawn_with_free = |free: usize| {
                let mut held: Vec<std::fs::File> =
                    std::iter::from_fn(|| std::fs::File::open("/dev/null").ok()).collect();
                held.truncate(held.len() - free);
                let stages: [StageSpec<'_>; 3] = std::array::from_fn(|_| stage(&["/bin/cat"]));
                let spawned = OsSpawner { open_file_limit: None }.spawn(&stages, Path::new("/tmp"));
                drop(held);
                spawned.map(|children| {
                    children.iter().all(|child| matches!(child.wait(), Ok(EffectOutcome::Ok)))
                })
            };
            assert!(
                matches!(spawn_with_free(SPAWN_DESCRIPTORS), Ok(true)),
                "the pipe spawns and ends"
            );
            assert!(spawn_with_free(0).is_err(), "no descriptor free");
        }

        /// Every stage of a three-stage pipe finds fds 3–9 closed: a link's ends close on exec, so
        /// a stage inherits only its own stdin and stdout. A stage holding another link's write end
        /// would keep that link's reader from ever seeing end of input.
        #[test]
        fn pipe_stage_inherits_no_other_link() {
            let stages: [StageSpec<'_>; 3] = std::array::from_fn(|_| {
                stage(&[
                    "/bin/sh",
                    "-c",
                    "for fd in 3 4 5 6 7 8 9; do [ -e /dev/fd/$fd ] && exit 1; done; \
                     cat >/dev/null",
                ])
            });
            let children = OsSpawner { open_file_limit: None }
                .spawn(&stages, Path::new("/tmp"))
                .expect("spawn");
            for child in &children {
                assert_eq!(child.wait().expect("wait"), EffectOutcome::Ok);
            }
        }

        /// Partial-spawn rollback: stage 0 spawns a long-running `/bin/sleep 30`; stage 1's argv
        /// points at a nonexistent binary so `Command::spawn` returns ENOENT. The pipe must roll
        /// back: SIGKILL and reap stage 0 so no zombie remains.
        ///
        /// **Timing assertion.** The test verifies the call returns in well under the 30-second sleep
        /// window — the only way is if the rollback's SIGKILL took effect before returning. We don't
        /// pin the exact duration (kernel scheduling slop) but a 5-second upper bound is a generous
        /// proxy: a real bug would return after 30s (waiting for sleep to exit naturally).
        #[test]
        fn pipe_partial_spawn_failure_rolls_back_prior_stages() {
            let spawner = OsSpawner { open_file_limit: None };
            let sleeper = stage(&["/bin/sleep", "30"]);
            // ENOENT — exec(2) returns ENOENT, std::process::Command surfaces it as io::Error with
            // kind NotFound. Use a path that's guaranteed not to exist on any sane host.
            let missing = stage(&["/no/such/binary/specter-pipe-test"]);
            let stages = [sleeper, missing];
            let cwd = Path::new("/tmp");

            let start = Instant::now();
            let result = spawner.spawn(&stages, cwd);
            let elapsed = start.elapsed();

            assert!(result.is_err(), "stage-1 spawn must fail and propagate");
            // ENOENT manifests as io::ErrorKind::NotFound from std's spawn (or kind Other on older
            // Rust). We don't pin the exact kind — what matters is that the call returns an Err and
            // that the rollback completed inside it.
            assert!(
                elapsed < Duration::from_secs(5),
                "rollback must complete inside the call, not wait for sleep to exit naturally \
                 (elapsed = {elapsed:?})",
            );
        }
    }

    mod stdio {
        //! What a child finds on stdin, stdout and stderr: `/dev/null`, save where a pipe links two
        //! stages. Each test first points its own fd 0 at a pipe: nextest hands every test
        //! `/dev/null` as stdin, where a child that inherited fd 0 would pass for one handed
        //! `/dev/null`. The dup2 is process-wide, and no other test in this binary reads stdin.

        use super::super::*;
        use crate::testkit::stage;

        /// `null <path>`: whether the descriptor `path` names is `/dev/null` itself, tried three
        /// times. macOS keeps one `/dev/fd/N` vnode for every process and retypes it at each lookup,
        /// unlocked, so its stat fails `EBADF` now and then while another process looks the same
        /// number up (`bsd/miscfs/devfs/devfs_fdesc_support.c fdesc_allocvp`, `bsd/vfs/vfs_vnops.c
        /// vn_stat_noauth`); a descriptor that is not `/dev/null` fails all three.
        const NULL: &str = "null() { [ $1 -ef /dev/null ] || [ $1 -ef /dev/null ] \
                            || [ $1 -ef /dev/null ]; }";

        fn sh(script: &str) -> StageSpec<'static> {
            stage(&["/bin/sh", "-c", &format!("{NULL}; {script}")])
        }

        fn stdin_from_pipe() {
            let (read, _write) = io::pipe().expect("pipe");
            nix::unistd::dup2_stdin(&read).expect("dup2 onto fd 0");
        }

        #[test]
        fn spawn_puts_stdin_stdout_and_stderr_on_dev_null() {
            stdin_from_pipe();
            let check = sh("null /dev/stdin && null /dev/stdout && null /dev/stderr");
            let children = OsSpawner { open_file_limit: None }
                .spawn(&[check], Path::new("/tmp"))
                .expect("spawn");
            assert_eq!(children[0].wait().expect("wait"), EffectOutcome::Ok);
        }

        /// Three stages: a token crosses both links, so the middle stage reads one and writes the
        /// other.
        #[test]
        fn spawn_rewires_only_the_links_between_stages() {
            stdin_from_pipe();
            let stages = [
                sh("null /dev/stdin && null /dev/stderr && echo specter-link"),
                sh("read l && [ \"$l\" = specter-link ] && null /dev/stderr && echo \"$l\""),
                sh("read l && [ \"$l\" = specter-link ] && null /dev/stdout && null /dev/stderr"),
            ];
            let children = OsSpawner { open_file_limit: None }
                .spawn(&stages, Path::new("/tmp"))
                .expect("spawn");
            for child in &children {
                assert_eq!(child.wait().expect("wait"), EffectOutcome::Ok);
            }
        }
    }

    mod limit {
        //! The open-file limit a child starts with: the one its spawner sets back, else the daemon's.

        use super::super::*;
        use crate::testkit::stage;
        use nix::sys::resource::RLIM_INFINITY;

        /// How a command run under `open_file_limit` ends, its script exiting 0 where its own soft
        /// limit reads `shown`, as `ulimit -n` shows it.
        fn starts_with(open_file_limit: Option<rlim_t>, shown: &str) -> EffectOutcome {
            let check = format!(r#"[ "$(ulimit -n)" = {shown} ]"#);
            let children = OsSpawner { open_file_limit }
                .spawn(&[stage(&["/bin/sh", "-c", &check])], Path::new("/tmp"))
                .expect("spawn");
            children[0].wait().expect("wait")
        }

        #[test]
        fn a_command_starts_with_the_limit_set_back_or_else_the_daemons() {
            assert_eq!(starts_with(Some(200), "200"), EffectOutcome::Ok, "the limit set back");
            let (own, _) = getrlimit(Resource::RLIMIT_NOFILE).expect("the test's own limit");
            let own =
                if own == RLIM_INFINITY { String::from("unlimited") } else { own.to_string() };
            assert_eq!(starts_with(None, &own), EffectOutcome::Ok, "the daemon's own");
        }
    }

    #[cfg(target_os = "macos")]
    mod macos {
        #![allow(unsafe_code)] // opens descriptors as the kqueue watcher does, and reads the limit.

        use super::super::*;
        use crate::testkit::stage;
        use std::os::fd::OwnedFd;

        /// macOS `posix_spawn` returns `EBADF` once the parent process holds more than ~10,200 open
        /// file descriptors (the kernel's `OPEN_MAX = 10240`). Specter's kqueue watcher opens one
        /// `O_EVTONLY` fd per watched directory, so trees with ~10k+ directories trip this limit on
        /// the first Effect spawn — the user-visible symptom is "deep tree, file changed, command
        /// silently never runs". The fix routes spawn through fork+exec via a `pre_exec` hook,
        /// installed there whatever it sets.
        ///
        /// This test pre-opens enough `O_EVTONLY` fds to push the process across the `OPEN_MAX`
        /// boundary, then asserts that `OsSpawner::spawn` succeeds. macOS-only: Linux/glibc
        /// `posix_spawn` is implemented as fork+exec under the hood and has no equivalent cap, so
        /// the test would be a no-op there (and would simply burn ~10k fds).
        #[test]
        fn spawn_succeeds_above_macos_posix_spawn_open_max() {
            // The kernel's `OPEN_MAX` is 10240 on every supported macOS version. Open `OPEN_MAX +
            // headroom` fds so we are unambiguously past the failure threshold for the posix_spawn
            // path; even if a future macOS update raises the limit, this test still exercises the
            // fork+exec route at scale.
            const FDS_TO_OPEN: usize = 10_500;

            // The process's `RLIMIT_NOFILE` may be lower than what we need; skip cleanly if so rather
            // than failing for an environment reason unrelated to the spawn behavior we want to
            // assert. CI on macOS typically allows 16k or more.
            let nofile_soft = unsafe {
                let mut rlim: libc::rlimit = std::mem::zeroed();
                if libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut rlim) != 0 {
                    return;
                }
                rlim.rlim_cur
            };
            if nofile_soft < FDS_TO_OPEN as u64 + 256 {
                eprintln!(
                    "skipping spawn_succeeds_above_macos_posix_spawn_open_max: \
                     RLIMIT_NOFILE soft = {nofile_soft}, need >= {}",
                    FDS_TO_OPEN + 256,
                );
                return;
            }

            // Open `FDS_TO_OPEN` directory fds as the kqueue watcher does: event-only, closed on
            // exec. We stat any always-present path; the fd count is what matters, not what's behind
            // it.
            let cstr = std::ffi::CString::new("/").unwrap();
            let mut fds: Vec<OwnedFd> = Vec::with_capacity(FDS_TO_OPEN);
            for _ in 0..FDS_TO_OPEN {
                let raw = unsafe { libc::open(cstr.as_ptr(), libc::O_EVTONLY | libc::O_CLOEXEC) };
                if raw < 0 {
                    // If we couldn't open enough fds (RLIMIT_NOFILE, EMFILE), skip — the test's
                    // premise (cross OPEN_MAX) hasn't been met.
                    eprintln!(
                        "skipping spawn_succeeds_above_macos_posix_spawn_open_max: \
                         open() failed at fd #{} (errno={})",
                        fds.len(),
                        std::io::Error::last_os_error(),
                    );
                    return;
                }
                fds.push(unsafe { <OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(raw) });
            }
            assert!(fds.len() >= FDS_TO_OPEN, "must open enough fds to trip OPEN_MAX");

            // The actual assertion: `OsSpawner::spawn` must succeed. Without the `pre_exec` hook,
            // Rust std would route through posix_spawn and fail with EBADF here. With the hook,
            // fork+exec is used and succeeds.
            let spawner = OsSpawner { open_file_limit: None };
            let cwd = Path::new("/tmp");
            let children = spawner
                .spawn(&[stage(&["/bin/sh", "-c", "exit 0"])], cwd)
                .expect("spawn must succeed under high fd pressure (fork+exec route)");
            let outcome = children[0].wait().expect("wait must succeed for a spawned child");
            assert_eq!(outcome, EffectOutcome::Ok, "child exited cleanly; outcome should be Ok");

            // Drop the OwnedFds explicitly; closing 10k+ fds at end-of-test adds visible time to
            // the test runner output and we'd rather log the close-time once than have it linger in
            // `Drop`.
            drop(fds);
        }
    }
}
