//! Signal-handler installation + signal-pipeline surface.
//!
//! [`register_signal_handlers`] runs at `app::try_run`'s prologue, *before* any other production
//! action. [`SignalPipe::new`] installs `sa_sigaction` for each of [`HANDLED_SIGNALS`] on
//! construction — any signal arriving during the rest of init is captured by the signal-pipeline's
//! internal pipe (owned by the returned [`SignalPipe`]), and ends the driver's first wait. Without
//! this lift, SIGTERM during config load would fall through to the kernel default (immediate process
//! death) and bypass orderly shutdown.
//!
//! [`SignalPipe`] exists for one reason: expose the signal pipe's read end via [`AsFd`], for the
//! driver to wait on. Holding one live for the daemon's lifetime closes the registration-tear-down
//! gap an intermediate drop-then-recreate dance during boot would have opened (signal-hook
//! unregisters our handler chain entries on [`SignalPipe`] drop; a gap window would leak signals to
//! the kernel default).
//!
//! The double-tap shutdown vocabulary ([`HARD_EXIT_WINDOW`], [`HARD_EXIT_CODE`],
//! [`HARD_SHUTDOWN_CONFIRM_TIMEOUT`]) lives here so the registration site and the dispatch consumer
//! share one source of truth.

use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
use signal_hook::iterator::backend::SignalDelivery;
use signal_hook::iterator::exfiltrator::SignalOnly;
use std::io;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixStream;
use std::time::Duration;

/// The signal set the bin handles end-to-end, which [`SignalPipe::new`] installs and delivers: SIGHUP
/// for reload, SIGINT / SIGTERM for shutdown (with double-tap escalation).
pub(crate) const HANDLED_SIGNALS: [i32; 3] = [SIGHUP, SIGINT, SIGTERM];

/// Max gap between two terminations before the second escalates to a hard exit. Operator pressing
/// Ctrl-C twice in <2s → "I'm done waiting."
pub(crate) const HARD_EXIT_WINDOW: Duration = Duration::from_secs(2);

/// Exit code conventionally used for "killed by SIGINT" (128 + 2).
pub(crate) const HARD_EXIT_CODE: i32 = 130;

/// How long the hard exit waits for the actuator's phase 3 pulse, its SIGKILL sent to every running
/// command, before it exits regardless.
///
/// A healthy fanout is a `kill(2)` a command, so the pulse comes well inside the bound: 200 ms leaves
/// the cross-thread hop and many commands' signals room under scheduler contention, and keeps a
/// double Ctrl-C prompt. The bound is for a *wedged* actuator — a deadlocked wait thread, a panic
/// in the fanout — and a command the fanout missed then outlives the daemon, reparented, which the
/// bound accepts.
pub(crate) const HARD_SHUTDOWN_CONFIRM_TIMEOUT: Duration = Duration::from_millis(200);

/// The signals caught and not read yet, and the pipe whose byte says there are some.
///
/// Built on [`SignalDelivery`] directly (not `signal_hook::iterator::Signals`) because the latter's
/// inner delivery field is module-private — there is no path through it to the read-end fd the driver
/// waits on. The `backend` module is signal-hook's documented substrate for async-runtime adapter
/// crates; using it here matches that contract.
///
/// The inner pipe blocks: the only read site is `SignalDelivery::flush`, which uses `MSG_DONTWAIT`
/// on every `recv`.
#[derive(Debug)]
pub(crate) struct SignalPipe {
    delivery: SignalDelivery<UnixStream, SignalOnly>,
}

impl SignalPipe {
    /// Construct a fresh signal pipeline, installing `sa_sigaction` for every signal in
    /// [`HANDLED_SIGNALS`] before returning.
    ///
    /// `SignalDelivery::with_pipe`'s constructor loop calls `Handle::add_signal` per entry, which
    /// synchronously runs `signal_hook_registry::register_sigaction` before the loop iteration
    /// returns — by the time this function returns, every handler in the set is installed. The
    /// prologue-before-config-load discipline at [`crate::app::run`] depends on this synchronicity.
    pub(crate) fn new() -> io::Result<Self> {
        let (read, write) = UnixStream::pair()?;
        let delivery = SignalDelivery::with_pipe(read, write, SignalOnly, HANDLED_SIGNALS)?;
        Ok(Self { delivery })
    }

    /// The signals caught since the last read, each once, in the order of their numbers. Waits for
    /// none.
    pub(crate) fn read(&mut self) -> Vec<i32> {
        self.delivery.pending().collect()
    }
}

impl AsFd for SignalPipe {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.delivery.get_read().as_fd()
    }
}

/// Register `sa_sigaction` handlers for [`HANDLED_SIGNALS`] and return their [`SignalPipe`], which
/// the driver holds for as long as the daemon runs: the handlers go with it.
///
/// Called from `app::try_run`'s prologue — *before* config load, log init, and channel allocation:
/// [`crate::app`]'s init order says why.
pub(crate) fn register_signal_handlers() -> io::Result<SignalPipe> {
    SignalPipe::new()
}
