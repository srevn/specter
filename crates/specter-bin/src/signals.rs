//! The signals the daemon takes ([`SignalPipe`]): SIGHUP to reload, SIGINT and SIGTERM to stop.

use nix::sys::signal::SigSet;
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
use signal_hook::iterator::backend::SignalDelivery;
use signal_hook::iterator::exfiltrator::SignalOnly;
use std::io;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixStream;

/// The signals caught and not read yet, and the pipe whose byte says there are some.
///
/// Built on signal-hook's `backend`, its substrate for a reactor of one's own: the `Signals` over
/// it keeps to itself the descriptor the driver waits on.
#[derive(Debug)]
pub(crate) struct SignalPipe {
    delivery: SignalDelivery<UnixStream, SignalOnly>,
}

impl SignalPipe {
    /// Catch each signal the daemon takes, its handler standing as this returns, and block none. A
    /// mask is handed on: by the daemon's parent to this thread, and by this one to each thread and
    /// each command started from it. With SIGTERM in it the daemon would hear no stop, and a command
    /// would run past its `timeout` to the SIGKILL a grace later.
    ///
    /// Once the pipe has dropped they are ignored, and end nothing: signal-hook takes no handler
    /// back out (signal-hook-registry `unregister`).
    pub(crate) fn new() -> io::Result<Self> {
        // Left blocking: signal-hook reads and writes it by calls that wait for nothing.
        let (read, write) = UnixStream::pair()?;
        let delivery =
            SignalDelivery::with_pipe(read, write, SignalOnly, [SIGHUP, SIGINT, SIGTERM])?;
        // Behind the handlers: a signal that waits already would end the daemon ahead of them.
        SigSet::empty().thread_set_mask()?;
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

#[cfg(test)]
mod tests {
    use super::{SIGTERM, SignalPipe};
    use nix::sys::signal::{SigSet, Signal, raise};

    /// A daemon started with every signal blocked, and a SIGTERM waiting, reads that one, and blocks
    /// none from there on.
    #[test]
    fn a_signal_that_waits_blocked_as_the_daemon_starts_is_read() {
        SigSet::all().thread_set_mask().expect("every signal is blocked");
        raise(Signal::SIGTERM).expect("it waits");

        let mut signals = SignalPipe::new().expect("the signals are caught");

        assert_eq!(signals.read(), [SIGTERM]);
        assert_eq!(SigSet::thread_get_mask().expect("the mask reads"), SigSet::empty());
    }
}
