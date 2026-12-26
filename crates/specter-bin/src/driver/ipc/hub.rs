//! [`Hub`] — owner of the operator-IPC kernel-fd surface: the bound listener, the per-conn map, the
//! per-conn Token allocator, and the [`Registry`] clone the conn lifecycle uses for register /
//! deregister.
//!
//! Constructed once by `App::run` from the [`Registry`] clone minted via
//! [`crate::driver::Reactor::registry_clone`]. Owned by [`crate::driver::EngineDriver`] for the rest
//! of the daemon's lifetime, dropped BEFORE [`crate::driver::Reactor`] so the explicit `Drop` impl
//! below can deregister listener + every live conn stream against a still-live Poll selector.
//!
//! # Drop order
//!
//! Field order on [`Hub`] is the drop order, and the explicit [`Drop`] impl runs before any
//! field-order drop touches a Source. The discipline:
//!
//! 1. **`Drop::drop` runs first** — `Registry::deregister` for the listener and every live conn
//!    stream. The Reactor's Poll selector is still live at this moment (the
//!    [`crate::driver::EngineDriver`] field order places `ipc` before `reactor`), so the deregister
//!    calls succeed against the underlying selector via this server's [`Registry`] clone. Errors
//!    are best-effort.
//! 2. **`listener`** drops — closes the bound socket fd; any racing client connect that observed
//!    the listener now sees the socket gone before any other server state is torn down.
//! 3. **`conns`** drops — each connection's stream closes, deregistered above; one that ended before
//!    was deregistered as it did ([`Hub::flush`]).
//! 4. **`registry`** drops — the [`Registry::try_clone()`] handle releases one Arc-reference on the
//!    underlying selector. The Reactor's Poll still holds the other reference; the selector closes
//!    when Reactor drops.
//! 5. **`next_conn_token`** drops — a plain `usize`; no resource implications.
//! 6. **`spare`** and **`paused_until`** drop last — a descriptor on `/dev/null` and an instant,
//!    neither registered.

use super::conns::ConnState;
use crate::ipc::framing::{MAX_LINE_BYTES, encode_line};
use crate::ipc::protocol::{ResponsePayload, WireErrorCode};
use crate::ipc::wire::WireLine;
use mio::net::UnixStream;
use mio::{Interest, Registry, Token};
use std::cell::OnceCell;
use std::collections::BTreeMap;
use std::fs::File;
use std::io;
use std::time::{Duration, Instant};

/// The first connection's [`Token`], past every static source's (`crate::driver::reactor`), with
/// room between for more of those.
const TOKEN_CONN_BASE: usize = 0x100;

/// Concurrent IPC client cap. Bound by the operator hand-control envelope (one engineer typically
/// holds ≤2 sessions: a `tail` and a verb shell); the cap survives mostly as a denial-of-service
/// floor against a misbehaving client opening connections in a loop.
pub(in crate::driver) const MAX_IPC_CONNS: usize = 8;

/// How long the listener waits once an accept fails with an error that stands before it is read
/// again: long enough that the error costs the driver a wake a pause, where reading at once would
/// spin it. The order of the config's quiet window.
const ACCEPT_PAUSE: Duration = Duration::from_millis(100);

/// Owner of the operator-IPC kernel-fd surface. See module rustdoc for the drop-order discipline
/// the field order + explicit [`Drop`] impl encode.
pub(crate) struct Hub {
    /// The bound operator-IPC socket. Drops after the explicit `Drop::drop` deregisters it; closing
    /// the bind fd then means any racing client connect sees the socket gone before any per-conn
    /// teardown reaches the kernel.
    listener: mio::net::UnixListener,
    /// The live connections, served in the order they came: a token is minted past every other.
    conns: BTreeMap<Token, ConnState>,
    /// The Reactor's own registry, by a clone of its handle: the listener's registration and each
    /// connection's are made through it. Dropped after `conns` so the deregister calls in
    /// `Drop::drop` have a live registry to reach.
    registry: Registry,
    /// The next connection's token ([`Self::allocate_conn_token`]).
    next_conn_token: usize,
    /// A descriptor held to be given up for each accept ([`Self::drain_accept`]): none while another
    /// thread holds the slot it gave up.
    spare: Option<File>,
    /// Until when an accept error that stands holds the listener back; none while its accepts
    /// succeed.
    paused_until: Option<Instant>,
}

impl Hub {
    /// The most descriptors the hub holds at once: a connection a client, [`MAX_IPC_CONNS`] at most,
    /// its spare, and the one in hand while a client past them is told it is refused.
    pub(crate) const DESCRIPTORS: usize = MAX_IPC_CONNS + 2;

    /// Construct the server from a bound listener + the Registry clone the Reactor handed back.
    ///
    /// `listener` is the bound `std::os::unix::net::UnixListener` from
    /// [`crate::ipc::socket::bind_socket_atomic`]; we re-wrap it into mio's flavor after setting
    /// non-blocking. `registry` is the [`Registry::try_clone()`] handle minted via
    /// [`crate::driver::Reactor::registry_clone`]; it shares the underlying selector with the
    /// Reactor's Poll.
    ///
    /// # Errors
    ///
    /// Propagates [`io::Error`] from `set_nonblocking` or the listener registration — both are
    /// programmer-error or kernel-pressure failures. The caller treats any error as startup-fatal.
    pub(crate) fn new(
        listener: std::os::unix::net::UnixListener, registry: Registry,
    ) -> io::Result<Self> {
        // Listener: must be non-blocking before mio observes it (mio's `from_std` does not set the
        // flag), or the next `accept()` would block the reactor thread on an empty listen queue.
        listener.set_nonblocking(true)?;
        let mut listener = mio::net::UnixListener::from_std(listener);
        registry.register(
            &mut listener,
            super::super::reactor::TOKEN_LISTENER,
            Interest::READABLE,
        )?;
        Ok(Self {
            listener,
            conns: BTreeMap::new(),
            registry,
            next_conn_token: TOKEN_CONN_BASE,
            spare: spare(),
            paused_until: None,
        })
    }

    /// Accept every pending connection in this tick, bounded above by `MAX_IPC_CONNS * 2` iterations
    /// (see [`MAX_IPC_CONNS`]), and refuse those the daemon cannot take. Read when the listener is
    /// ready, and when its pause has passed ([`Self::paused_until`]); no error of it stops the
    /// daemon.
    ///
    /// Edge-triggered, the listener is reported again only when a client connects: a loop that stops
    /// short of `WouldBlock` leaves a connection queued that would wait for the next client, so each
    /// way out that leaves one brings the listener back — at once where the tick's bound stopped
    /// it, after [`ACCEPT_PAUSE`] where an error stands.
    ///
    /// # Per-tick cap
    ///
    /// The bound is `MAX_IPC_CONNS * 2`: enough headroom for [`MAX_IPC_CONNS`] legitimate accepts
    /// (filling the conn map) plus the same again of cap-busy refusals stacked behind them in the
    /// listen queue. A peer pushing accepts faster than we drain would otherwise starve every other
    /// Source on the reactor; this bound forces a yield to the rest of the tick's drain pass after
    /// at most `2 * MAX_IPC_CONNS` accepts. The listener is registered again on the way out, which
    /// re-checks its readiness (`ep_modify` on Linux, `EV_ADD | EV_CLEAR` on kqueue — `mio` 1.2.0
    /// `sys/unix/selector/{epoll,kqueue}.rs`): the next poll reports it, and the next tick drains
    /// another batch.
    ///
    /// # Refusals
    ///
    /// A client the daemon cannot take is accepted and refused: it is written one structured
    /// [`WireErrorCode::Busy`] line, non-blocking and best-effort, and its connection closes, so it
    /// is told rather than left queued. One arrives past [`MAX_IPC_CONNS`] live connections. One
    /// arrives when the daemon has no descriptor free: each accept is made into the slot of the spare
    /// descriptor the hub gives up for it, and a connection that leaves no slot to take the spare
    /// back is refused, the spare taken back once it closes. So while the hub holds its spare the
    /// kernel is asked for no descriptor the daemon has not got, which matters on macOS: xnu drops
    /// a connection it cannot give one (`bsd/kern/uipc_syscalls.c accept_nocancel`), and its client
    /// would read only the close.
    ///
    /// A connection aborted before its accept is gone from the queue, and skipped. One that cannot
    /// be registered is dropped. An accept that fails otherwise holds the listener back for
    /// [`ACCEPT_PAUSE`]: registered again at once, a listener whose accept goes on failing — the
    /// spare's slot taken by another thread's `open`, `ENOMEM`, `ENOBUFS` — would be ready at every
    /// poll.
    pub(in crate::driver) fn drain_accept(&mut self, now: Instant) {
        for _ in 0..MAX_IPC_CONNS.saturating_mul(2) {
            drop(self.spare.take());
            let accepted = self.listener.accept();
            self.spare = spare();
            match accepted {
                Ok((stream, _)) if self.spare.is_none() => {
                    tracing::warn!("ipc client refused: no descriptor free");
                    refuse(stream, "no descriptor free");
                    self.spare = spare();
                }
                Ok((stream, _)) if self.conns.len() >= MAX_IPC_CONNS => {
                    refuse(stream, "max concurrent connections");
                }
                Ok((stream, _)) => self.admit(stream),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return self.resume(),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted
                    ) => {}
                Err(error) => return self.pause(now, &error),
            }
        }
        if let Err(error) = self.registry.reregister(
            &mut self.listener,
            super::super::reactor::TOKEN_LISTENER,
            Interest::READABLE,
        ) {
            self.pause(now, &error);
        }
    }

    /// Until when an accept error that stands holds the listener back: [`Self::drain_accept`] reads
    /// it again once that has passed.
    pub(in crate::driver) const fn paused_until(&self) -> Option<Instant> {
        self.paused_until
    }

    /// When the hub is next due a tick that no wake brings: at once while a connection's request
    /// stands read ([`ConnState::is_due`]), else as the listener's pause ends.
    pub(in crate::driver) fn next_due(&self, now: Instant) -> Option<Instant> {
        if self.conns.values().any(ConnState::is_due) { Some(now) } else { self.paused_until }
    }

    /// Take `stream` as a live connection; one that cannot be registered is dropped.
    fn admit(&mut self, stream: UnixStream) {
        let token = self.allocate_conn_token();
        match ConnState::new(stream, token, &self.registry) {
            Ok(conn) => {
                self.conns.insert(token, conn);
            }
            Err(error) => tracing::warn!(?token, ?error, "ipc connection unregistrable; dropped"),
        }
    }

    /// Hold the listener back for [`ACCEPT_PAUSE`] after its accept failed with `error`, said once
    /// a stretch of failures.
    fn pause(&mut self, now: Instant, error: &io::Error) {
        if self.paused_until.is_none() {
            tracing::warn!(
                ?error,
                "ipc accept failed; the listener is read again after each pause"
            );
        }
        self.paused_until = Some(now + ACCEPT_PAUSE);
    }

    /// The listener's accepts succeed again: said once, where a pause held it back.
    fn resume(&mut self) {
        if self.paused_until.take().is_some() {
            tracing::info!("ipc accepts again");
        }
    }

    /// Mint the next connection's [`Token`], from [`TOKEN_CONN_BASE`] on, none twice: it keys the
    /// connection, and one minted again would take the place of another client's. More accepts than
    /// a `usize` counts is no daemon's life, and panics.
    const fn allocate_conn_token(&mut self) -> Token {
        let raw = self.next_conn_token;
        self.next_conn_token = raw
            .checked_add(1)
            .expect("conn token allocation overflowed usize — unreachable in practice");
        Token(raw)
    }

    /// Queue `line` for each client whose subscription takes it, encoded once, where one first does:
    /// each connection is lent one cell ([`ConnState::push_line`]). A storm's lines, said once a
    /// change, cost a subscriber that takes none of them a filter's read apiece, where an encode
    /// costs more than the step that said the line.
    ///
    /// A tick's lines leave in one write a client, as it ends ([`Self::flush`]).
    pub(in crate::driver) fn dispatch_to_subscribers(&mut self, line: &WireLine<'_>) {
        let bytes = OnceCell::new();
        for conn in self.conns.values_mut() {
            conn.push_line(line, &bytes);
        }
    }

    /// Whether any client has subscribed: where none has, a step's lines are given no time and made
    /// no [`WireLine`] of.
    pub(in crate::driver) fn has_any_subscriber(&self) -> bool {
        self.conns.values().any(ConnState::is_subscribed)
    }

    /// The next request of each client that has one to be taken ([`ConnState::take_request`]): one
    /// a client, so that one which asks on holds the loop for one response a tick. Every connection
    /// is read, whichever woke the poll, as the watcher is.
    pub(super) fn take_requests(&mut self) -> Vec<(Token, Vec<u8>)> {
        self.conns
            .iter_mut()
            .filter_map(|(&token, conn)| Some((token, conn.take_request()?)))
            .collect()
    }

    /// The connection of `token`, whose request this tick took: none ends before the tick's end.
    pub(super) fn conn_mut(&mut self, token: Token) -> &mut ConnState {
        self.conns.get_mut(&token).expect("a connection ends as a tick does")
    }

    /// The tick's last act for its clients: write what is queued for each, as far as it takes it at
    /// once, and have the poll wake each connection for what it waits for from here
    /// ([`ConnState::wait`]). Waits on no client.
    ///
    /// The one place a connection ends, where its client is gone or it is over: out of the poll,
    /// then out of the map, which closes its socket.
    pub(super) fn flush(&mut self) {
        let registry = &self.registry;
        self.conns.retain(|&token, conn| {
            let Err(error) = conn.flush().and_then(|()| conn.wait(token, registry)) else {
                return true;
            };
            match error.kind() {
                // Its client has asked its last, and has all it asked for: an end like any other.
                io::ErrorKind::UnexpectedEof => {}
                io::ErrorKind::InvalidData => tracing::warn!(
                    ?token,
                    "ipc request line exceeds {MAX_LINE_BYTES} bytes; connection closed"
                ),
                _ => tracing::debug!(?token, ?error, "ipc client gone; connection closed"),
            }
            conn.deregister(registry);
            false
        });
    }
}

/// A descriptor on `/dev/null`, to give up for an accept; none where no descriptor is free.
fn spare() -> Option<File> {
    File::open("/dev/null").ok()
}

/// Refuse a client the daemon cannot take: one non-blocking write of a [`WireErrorCode::Busy`] line
/// saying why — `WouldBlock` against a peer whose receive buffer is full leaves it no bytes, and
/// the reactor never blocks — then the connection closes.
fn refuse(mut stream: UnixStream, why: &str) {
    use std::io::Write;
    let refusal = ResponsePayload::Err { code: WireErrorCode::Busy, error: why.into() };
    let _ = stream.write(&encode_line(&refusal));
}

impl Drop for Hub {
    /// Explicit `deregister` for the listener + every live conn stream ahead of the field-order drop
    /// that closes their fds. mio's contract calls for "deregister before drop"; relying on the
    /// source's own `Drop` to release the registration is a contract violation, even though in
    /// practice the field-order drop reaches each fd before the underlying selector closes.
    ///
    /// The Reactor's Poll selector is still live at this moment (the [`crate::driver::EngineDriver`]
    /// field order places `ipc` before `reactor`), so the deregister calls reach the same kernel-side
    /// state the registrations created.
    ///
    /// Errors are best-effort: Drop must not unwind, and the log channel may already be gone at this
    /// teardown phase, which is fine: the next process boot re-creates everything against a fresh
    /// selector regardless.
    fn drop(&mut self) {
        let _ = self.registry.deregister(&mut self.listener);
        for conn in self.conns.values_mut() {
            conn.deregister(&self.registry);
        }
        // Field-order drop (listener → conns → registry → counter) runs after this method returns.
    }
}

impl std::fmt::Debug for Hub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hub")
            .field("conn_count", &self.conns.len())
            .field("next_conn_token", &self.next_conn_token)
            .finish_non_exhaustive()
    }
}
