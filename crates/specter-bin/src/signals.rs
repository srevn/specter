//! The signals the daemon takes ([`SignalPipe`]): SIGHUP to reload, SIGINT and SIGTERM to stop.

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
    /// Catch each signal the daemon takes: its handler stands as this returns.
    ///
    /// Once the pipe has dropped they are ignored, and end nothing: signal-hook takes no handler
    /// back out (signal-hook-registry `unregister`).
    pub(crate) fn new() -> io::Result<Self> {
        // Left blocking: signal-hook reads and writes it by calls that wait for nothing.
        let (read, write) = UnixStream::pair()?;
        let delivery =
            SignalDelivery::with_pipe(read, write, SignalOnly, [SIGHUP, SIGINT, SIGTERM])?;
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
