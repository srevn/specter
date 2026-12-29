//! The clients' half of the driver's thread ([`Hub`]): the listener they connect to, and a connection
//! for each ([`super::conns`]).

use super::conns::Conn;
use crate::driver::reactor::{Interest, Wake};
use crate::ipc::framing::{MAX_REQUEST_BYTES, encode_line};
use crate::ipc::protocol::{ErrorCode, RequestRefusal, ResponsePayload};
use crate::ipc::socket;
use crate::ipc::wire::WireLine;
use std::cell::OnceCell;
use std::io::{ErrorKind, Write};
use std::iter;
use std::os::fd::AsFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::time::{Duration, Instant};

/// The most clients served at once. A hand holds one or two, a `tail` and a verb's: what meets it
/// is a client that connects in a loop.
pub(in crate::driver) const MAX_IPC_CONNS: usize = 8;

/// How long the listener is left out of the wait once an accept fails with an error that stands:
/// long enough that the error costs the driver a tick a pause, where a listener still waited for
/// would spin it. The order of the config's quiet window.
const ACCEPT_PAUSE: Duration = Duration::from_millis(100);

/// The listener, and the clients it brought.
pub(crate) struct Hub {
    /// Its accept waits for nobody ([`socket::bind_socket_atomic`]).
    listener: UnixListener,
    /// The live connections, served in the order they came. A client's place among them holds while
    /// a tick answers it, and no longer.
    conns: Vec<Conn>,
    /// Until when the listener is left out of the wait, its last accept having failed; none while
    /// they succeed.
    paused_until: Option<Instant>,
}

impl Hub {
    /// The most descriptors the hub holds at once: a connection a client, [`MAX_IPC_CONNS`] at most,
    /// and the one in hand while a client past them is told it is refused.
    pub(crate) const DESCRIPTORS: usize = MAX_IPC_CONNS + 1;

    /// A hub over the bound, non-blocking `listener`.
    pub(crate) const fn new(listener: UnixListener) -> Self {
        Self { listener, conns: Vec::new(), paused_until: None }
    }

    /// What brings the thread back to the listener, a client or the end of its pause, and to each
    /// connection ([`Conn::waits_for`]): one it has nothing to come back to has ended with its tick
    /// ([`Self::flush`]).
    pub(in crate::driver) fn waits_for(&self) -> impl Iterator<Item = Wake<'_>> {
        let client = Wake::Ready(self.listener.as_fd(), Interest::READABLE);
        iter::once(self.paused_until.map_or(client, Wake::Due))
            .chain(self.conns.iter().filter_map(Conn::waits_for))
    }

    /// Take the next client that waits at the listener, or refuse it past [`MAX_IPC_CONNS`] live
    /// connections, one whose client has closed since the last tick among them, for it ends as this
    /// tick does ([`Self::flush`]). One a tick: whoever is left ends the next wait.
    ///
    /// An error stops nothing. It stands, and leaves the listener out of the wait for
    /// [`ACCEPT_PAUSE`]. With no descriptor free Linux and FreeBSD answer one though nobody waits.
    pub(super) fn accept(&mut self, now: Instant) {
        // Each word on a pause is said once a stretch of failures.
        match socket::accept(&self.listener) {
            Ok(client) => {
                if self.paused_until.take().is_some() {
                    tracing::info!("ipc accepts again");
                }
                match client {
                    Some(stream) if self.conns.len() < MAX_IPC_CONNS => {
                        self.conns.push(Conn::new(stream));
                    }
                    Some(stream) => refuse(stream),
                    None => {}
                }
            }
            Err(error) => {
                if self.paused_until.replace(now + ACCEPT_PAUSE).is_none() {
                    tracing::warn!(
                        ?error,
                        "ipc accept failed; the listener is read again after each pause"
                    );
                }
            }
        }
    }

    /// Queue `line` for each client whose subscription takes it, encoded once, where one first does:
    /// each connection is lent one cell ([`Conn::push_line`]). A storm's lines, said once a change,
    /// cost a subscriber that takes none of them a filter's read apiece, where an encode costs more
    /// than the step that said the line.
    ///
    /// A tick's lines leave in one write a client, as it ends ([`Self::flush`]).
    pub(in crate::driver) fn dispatch_to_subscribers(&mut self, line: &WireLine<'_>) {
        let bytes = OnceCell::new();
        for conn in &mut self.conns {
            conn.push_line(line, &bytes);
        }
    }

    /// Whether any client has subscribed: where none has, a step's lines are given no time and made
    /// no [`WireLine`] of.
    pub(in crate::driver) fn has_any_subscriber(&self) -> bool {
        self.conns.iter().any(Conn::is_subscribed)
    }

    /// The next request of each client, where one is due, beside the client's place
    /// ([`Conn::take_request`]): one a client, so that one which asks on holds the loop for one
    /// response a tick. Every connection is read, as every source is.
    pub(super) fn take_requests(&mut self) -> Vec<(usize, Vec<u8>)> {
        self.conns
            .iter_mut()
            .enumerate()
            .filter_map(|(client, conn)| Some((client, conn.take_request()?)))
            .collect()
    }

    /// The connection of `client`, whose request this tick took.
    pub(super) fn conn_mut(&mut self, client: usize) -> &mut Conn {
        &mut self.conns[client]
    }

    /// Write what is queued for each client, as far as it takes it at once ([`Conn::flush`]). Waits
    /// on no client.
    ///
    /// The one place a connection ends, where its client is gone or it is over: let go, which closes
    /// its socket.
    pub(super) fn flush(&mut self) {
        self.conns.retain_mut(|conn| {
            let Err(error) = conn.flush() else {
                return true;
            };
            match error.kind() {
                // Its client has asked its last, and has all it asked for: an end like any other.
                ErrorKind::UnexpectedEof => {}
                ErrorKind::InvalidData => tracing::warn!(
                    "ipc request line exceeds {MAX_REQUEST_BYTES} bytes; connection closed"
                ),
                _ => tracing::debug!(?error, "ipc client gone; connection closed"),
            }
            false
        });
    }
}

/// Tell a client past the cap why it is refused, by one [`ErrorCode::Busy`] line, and close its
/// connection, so that it is not left queued. A write that would block is let go.
fn refuse(mut stream: UnixStream) {
    let refusal = ResponsePayload::Err(RequestRefusal {
        code: ErrorCode::Busy,
        error: "max concurrent connections".into(),
    });
    let _ = stream.write(&encode_line(&refusal));
}
