//! `specter-sensor` — dual-backend Watcher (kqueue / inotify) + Prober pool. The traits are
//! platform-agnostic; the backend implementations are `#[cfg]`-gated modules (kqueue on BSD / macOS,
//! inotify on Linux).

// Sensor legitimately needs `unsafe` for kqueue / inotify / epoll / eventfd FFI; `warn` is the
// looser-than-workspace setting that lets individual sites opt in to silenced unsafe at the audit
// boundary.
//
// The two FFI-only modules (`kqueue/ffi.rs`, `inotify/ffi.rs`) carry a module-level
// `#![allow(unsafe_code)]`: every `unsafe` block in those files is a syscall wrapper, and pinning
// the audit boundary at the file edge scales to ~30 blocks without per-block ceremony. Adding a
// non-FFI helper to either file would inherit the silence — so don't.
//
// Per-call-site `#[allow(unsafe_code)]` is reserved for the rare isolated `unsafe` block that lives
// outside an FFI-only module: a test helper, or a fixture of `testkit::kernel`.
#![warn(unsafe_code)]

// A watcher is kqueue's (macOS, FreeBSD) or inotify's (Linux). The crate states its targets here,
// once: elsewhere a build would stop at the `DefaultWatcher` alias, saying nothing of why, and no
// module carries a gate the crate already states.
#[cfg(not(any(target_os = "macos", target_os = "freebsd", target_os = "linux")))]
compile_error!("specter-sensor requires a watcher: kqueue (macOS / freebsd) or inotify (linux)");

use specter_core::{ClassSet, FsEvent, ProbeRequest, ProfileId, ResourceId, WatchOutcome};
use std::io;
use std::os::fd::AsFd;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

// Re-exported alongside the trait so the bin can name `WatcherEvent` and its variant payloads
// (`OverflowScope`, `WatchFailure`) via one crate path. `OverflowScope` lives in `core` because the
// engine consumes it as `Input::SensorOverflow.scope`, but the sensor → bin call site never touches
// `core` directly. The `pub use` doubles as the in-module import the trait + `WatcherEvent`
// definitions below need. `ProbeResponse` is the payload [`ProberResponseSender::send`] carries —
// re-exported so implementors don't have to reach across the `specter_core` crate boundary to name
// the type. [`SendError`] is the workspace-shared sender-error vocabulary — re-exported so
// `sensor::SendError` is a stable path for callers.
pub use specter_core::{OverflowScope, ProbeFailure, ProbeResponse, SendError, WatchFailure};

/// Sensor-side extension on [`WatchFailure`] that classifies an `io::Error` from a watch-install
/// syscall.
///
/// `WatchFailure` lives in `specter-core`, which is `libc`-banned per `deny.toml`, so the errno-name
/// match cannot live there. This trait keeps the constructor reachable as `WatchFailure::from_io(&e)`
/// while localising every `libc` reference to backends that actually link it.
pub trait WatchFailureExt: Sized {
    /// Map an `io::Error` (the kqueue / inotify watcher syscall surface) into the typed variant.
    /// Backends call this at the trait boundary — the kernel error vocabulary stops here.
    ///
    /// # Preconditions
    ///
    /// Classifies errors from **watch-install and watcher-drain syscalls only** (`inotify_add_watch`
    /// / `open(O_EVTONLY)` / `kevent` / `read(inotify_fd)`). `ENOSPC` is interpreted as inotify
    /// watch-limit (`max_user_watches`) exhaustion and maps to [`WatchFailure::Pressure`]; passing
    /// an `io::Error` from a data-path syscall (where `ENOSPC` means "disk full") would misclassify
    /// a real I/O fault as watch-pressure. Absence is the install's to draw first: a call that found
    /// nothing at the name answers [`WatchOutcome::Vanished`], no failure. And the call was made
    /// through `uninterrupted`, or retries `EINTR` itself, so the error is never an interruption.
    fn from_io(e: &io::Error) -> Self;
}

impl WatchFailureExt for WatchFailure {
    fn from_io(e: &io::Error) -> Self {
        let errno = e.raw_os_error().unwrap_or(0);
        match errno {
            libc::EMFILE | libc::ENFILE | libc::ENOSPC | libc::ENOMEM => Self::Pressure { errno },
            // A symlink refuses an `O_NOFOLLOW` open with `ELOOP`, and with `EMLINK` on FreeBSD.
            libc::EACCES | libc::EPERM | libc::ELOOP | libc::EMLINK => Self::Unwatchable { errno },
            _ => Self::Invariant { errno },
        }
    }
}

/// Sensor-side extension on [`ProbeFailure`] that classifies an `io::Error` from any read a probe
/// makes. The dual of [`WatchFailureExt`]: `core` may not name `libc`, so the errno match lives here.
pub trait ProbeFailureExt: Sized {
    /// Want of a resource, or a refusal by the path. Absence is the caller's to draw first: what
    /// reads as absent differs between a probe's root and the reads a walk makes below it.
    ///
    /// # Preconditions
    ///
    /// The error comes from a read — an `lstat`, a directory's open or its next entry — so `ENOSPC`
    /// is never a full disk: a read writes nothing. And the read was made through `uninterrupted`,
    /// so the error is never an interruption.
    fn from_io(e: &io::Error) -> Self;
}

impl ProbeFailureExt for ProbeFailure {
    fn from_io(e: &io::Error) -> Self {
        match e.raw_os_error() {
            Some(
                n @ (libc::EMFILE | libc::ENFILE | libc::ENOSPC | libc::ENOMEM | libc::EAGAIN),
            ) => Self::Pressure { errno: n },
            other => Self::Denied { errno: other.unwrap_or(libc::EIO) },
        }
    }
}

/// What `call` answers once the kernel does not interrupt it. An interruption says nothing of what
/// was read, so it is no answer: the call is made again, as std makes `open` again, for as long as
/// it is interrupted.
pub(crate) fn uninterrupted<T>(mut call: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    loop {
        match call() {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            answer => return answer,
        }
    }
}

/// One observation produced by [`FsWatcher::drain_ready`].
///
/// Two variants:
///
/// - [`Fs`](Self::Fs) — a per-resource filesystem event. The dominant variant; every `WatchOp::Watch`
///   install can produce these.
/// - [`Overflow`](Self::Overflow) — a kernel-level "events were dropped" signal that has no
///   `ResourceId` attached. inotify emits this on `IN_Q_OVERFLOW` (the `IDR` overflow → queue-wide
///   → `Global` scope); kqueue never emits it under v1 because `EV_CLEAR` coalesces but never
///   silently drops at the kernel level.
///
/// The bin lifts each variant into the engine's input vocabulary: `Fs` → `Input::FsEvent`; `Overflow`
/// → `Input::SensorOverflow`. The engine's response to `Overflow` is to reseed every in-scope
/// Profile.
#[derive(Debug, Clone)]
pub enum WatcherEvent {
    Fs { resource: ResourceId, event: FsEvent },
    Overflow { scope: OverflowScope },
}

/// Single-owner filesystem watcher. Its calls are the whole of its protocol: no call silences a
/// standing watch, and whether an event counts is the engine's to decide.
///
/// `Send + AsFd`. One thread at a time owns the watcher and drives every [`watch`](FsWatcher::watch)
/// / [`unwatch`](FsWatcher::unwatch) / [`drain_ready`](FsWatcher::drain_ready) call. The `Send` bound
/// is load-bearing for the bin's boot-time ownership transfer: the watcher is constructed on the
/// main thread and *moved* into the driver's `DriverHub` for the lifetime of the process. Once inside
/// that owner, every call is on the same thread by construction — there is no internal
/// synchronization. Blocking is the caller's responsibility: a reactor (mio::Poll, libc::poll, etc.)
/// registers [`AsFd::as_fd`] in edge-triggered mode to wake for it; `drain_ready` on a watcher with
/// nothing queued returns nothing, so a reactor may drain at every wake. The trait itself is
/// non-blocking — there is no wake mechanism, no deadline, no internal block; cross-thread
/// coordination lives in the reactor (e.g. `mio::Waker`), not on the watcher.
///
/// # `AsFd` contract
///
/// `as_fd()` is the load-bearing surface for reactor integration. The implementor's obligations:
///
/// - **Long-lived FD.** Return a [`std::os::fd::BorrowedFd`] backed by an owned kernel resource
///   (kqueue / inotify_init1 / equivalent) acquired in the watcher's constructor and held until drop.
///   Re-acquiring the resource per call would invalidate any external mio / epoll registration the
///   reactor took out against the returned RawFd.
/// - **Readability ⇒ events queued.** The kernel must mark the fd readable iff at least one record
///   is queued for delivery via [`drain_ready`](FsWatcher::drain_ready). A spurious wake (readable,
///   drain returns no events) is permitted but should be rare; a missed wake (events queued, fd stays
///   non-readable) silently strands the records. An event the watcher makes itself, inside
///   [`watch`](FsWatcher::watch), raises no record, and a record it reads off its queue inside a
///   call leaves none: [`owes`](FsWatcher::owes) says one is held.
/// - **Edge-triggered support.** Reactors register with edge semantics (`Interest::READABLE`); the
///   fd must transition from "drained" to "non-drained" via the kernel's internal queue state on
///   every fresh event arrival. [`drain_ready`](FsWatcher::drain_ready)'s drain-to-empty discipline
///   (see below) is the implementor's complement to this contract — partial drains leave the queue
///   non-empty, the next arrival can't fire an edge, and the record is silently stranded.
/// - **`BorrowedFd` lifetime.** The returned borrow is the call expression's scope; reactors capture
///   the underlying RawFd (`as_fd().as_raw_fd()` is `Copy`) before the borrow ends. Holding the
///   BorrowedFd across `&mut self` calls is unnecessary.
///
/// # Caller pattern (illustrative)
///
/// ```ignore
/// let mut events: Vec<WatcherEvent> = Vec::with_capacity(64);
/// poll.registry().register(
///     &mut SourceFd(&watcher.as_fd().as_raw_fd()),
///     WATCHER_TOKEN,
///     Interest::READABLE,
/// )?;
/// loop {
///     poll.poll(&mut mio_events, Some(timeout))?;
///     for ev in &mio_events {
///         if ev.token() == WATCHER_TOKEN {
///             events.clear();
///             watcher.drain_ready(&mut events)?;
///             for w in events.drain(..) {
///                 // dispatch into engine_inbound (FsEvent / SensorOverflow)
///             }
///         }
///     }
///     // Apply pending WatchOps between drains — same thread.
/// }
/// ```
pub trait FsWatcher: Send + AsFd {
    /// How long a reader may leave this watcher's queue unread while records keep arriving, and lose
    /// none: a busy watcher is read once a pace, not at every record it raises. Zero: at every
    /// record.
    const PACE: Duration;

    /// Put `r`'s watch on what `path` names, registered for `events` — the slot's class union;
    /// `ClassSet::EMPTY` registers the identity floor alone — and answer what it found
    /// ([`WatchOutcome`]): the slot's watch kept on the name's object, or placed on it where the
    /// name still holds it once the registration stands, letting go of one on an object the name no
    /// longer holds, each with the stat taken once the registration stood; the name found holding
    /// nothing, or another object since the bind resolved it; or what the install met. On anything
    /// but a placed watch the slot keeps exactly what it held.
    fn watch(&mut self, r: ResourceId, path: &Arc<Path>, events: ClassSet) -> WatchOutcome;

    /// Remove a watch. Idempotent on stale ids. The sensor releases its kernel-level registration
    /// (kqueue: closes the watched fd; inotify: `inotify_rm_watch(wd)`) and clears every internal
    /// map keyed by `r`. Pending kernel-level events for the resource (kqueue: queued events on the
    /// closed fd; inotify: events queued on the soon-to-be-reaped wd before `IN_IGNORED`) are
    /// sensor-internal and never cross the trait boundary.
    fn unwatch(&mut self, r: ResourceId);

    /// Whether the watcher holds what no queued record announces, for the next
    /// [`drain_ready`](Self::drain_ready) to hand over: an event of its own making — what a
    /// [`watch`](Self::watch) found of another slot — or records a call read off its queue.
    fn owes(&self) -> bool;

    /// How many kernel watches it holds, and of what share ([`WatchCount`]).
    fn count(&self) -> WatchCount;

    /// Read every record queued on the kqueue or inotify fd, until the kernel has none left
    /// (`EAGAIN`, or a `kevent(2)` that fills less than its buffer), and push the [`WatcherEvent`]s
    /// they make into `out`, with those of the records a call read since the last drain. Returns
    /// how many records were read since the last drain, whether or not one made an event.
    ///
    /// # Why drain-to-empty internally
    ///
    /// Edge-triggered readiness REQUIRES drain-to-empty: a partial drain leaves residual kernel-side
    /// records, and the next event must transition the fd from "not readable" to "readable" to fire
    /// an edge. If the kernel queue is still non-empty when the next record arrives, the edge does
    /// not fire and the new record is silently stranded. Pinning the loop *inside* the watcher makes
    /// the invariant a structural property of the trait, not a caller discipline.
    ///
    /// # One event a slot
    ///
    /// Each kernel backend reads its whole queue before it makes an event: a slot's records make at
    /// most one [`Fs`](WatcherEvent::Fs) event a drain, judged once against what the drain finds of
    /// its object, whatever order the kernel queued them in. The slots' events come in the order
    /// the slots were first named, and an [`Overflow`](WatcherEvent::Overflow) after them, once.
    ///
    /// # Errors
    ///
    /// `EINTR` is retried inside the FFI helpers. Any other syscall error classifies through
    /// [`WatchFailureExt::from_io`] and terminates the drain mid-stream; `out` may be partially
    /// populated on `Err`. The caller treats any `Err` as terminal for the watcher.
    fn drain_ready(&mut self, out: &mut Vec<WatcherEvent>) -> Result<usize, WatchFailure>;
}

/// Single-threaded watcher for the daemon's own config file.
///
/// Distinct from [`FsWatcher`]: that trait is the engine's per-Resource surface, with `watch` /
/// `unwatch` mutators and a vector drain. The config watcher has exactly one watch target (the
/// running process's config path) and no engine vocabulary at the boundary — just "kernel said
/// something happened (substantively)" or "nothing yet."
///
/// `Send + AsFd`: same discipline as [`FsWatcher`]. One thread at a time owns the watcher and drives
/// [`drain_ready`](Self::drain_ready); the `Send` bound supports the bin's boot-time hand-off into
/// the driver thread the same way it does for `FsWatcher`. A reactor blocks on [`AsFd::as_fd`] and
/// invokes `drain_ready` only when the reactor reports the fd readable. The trait itself is
/// non-blocking and owns no wake mechanism.
///
/// The `AsFd` contract is the same as [`FsWatcher`]'s: a long-lived kernel-resource-backed
/// [`std::os::fd::BorrowedFd`], kernel marks readable iff at least one record is queued for
/// [`drain_ready`](Self::drain_ready), edge-triggered transitions on every fresh event, borrow
/// lifetime is the call expression's scope.
///
/// **Why no engine vocabulary?** The kqueue parent-dir filter cannot see basename, so every
/// dir-contents change in the config's parent becomes a pulse — the watcher cannot pre-classify "this
/// was about the config file" without a syscall. The driver's lstat-vs-`FileMeta` filter is the
/// natural place to suppress noise *and* the place that owns the prior-meta-known state, so the
/// watcher stays a minimal kernel-event pump.
///
/// # Caller pattern (illustrative)
///
/// ```ignore
/// poll.registry().register(
///     &mut SourceFd(&watcher.as_fd().as_raw_fd()),
///     CONFIG_TOKEN,
///     Interest::READABLE,
/// )?;
/// loop {
///     poll.poll(&mut events, None)?;
///     for ev in &events {
///         if ev.token() == CONFIG_TOKEN {
///             match watcher.drain_ready() {
///                 Ok(true)  => { let _ = config_event_tx.try_send(()); }
///                 Ok(false) => { /* spurious wake / non-substantive */ }
///                 Err(e)    => { tracing::error!(?e, "config-watcher exit"); return; }
///             }
///         }
///     }
/// }
/// ```
pub trait ConfigWatcher: Send + AsFd {
    /// Drain every record currently queued on the underlying inotify / kqueue fd, looping internally
    /// to the EAGAIN-equivalent. Returns `true` iff at least one substantive event was observed
    /// (file-side record, or a basename-matched parent record on inotify; any parent pulse on kqueue
    /// since the watcher cannot pre-classify by basename without an extra syscall).
    ///
    /// Same non-blocking + drain-to-empty discipline as [`FsWatcher::drain_ready`]. `Ok(true)` is a
    /// *raw* pulse — the watcher does not decide whether the change is substantive at any deeper
    /// level than the basename match. Drivers debounce and lstat-filter.
    ///
    /// # Lifecycle invariants the implementor must honour
    ///
    /// - **Intra-batch order independence.** File-loss recovery decisions (the post-loop reopen after
    ///   an atomic-save's coalesced parent + file-terminal records) must be made *after* every batch
    ///   drained in this invocation, against the invocation's final state. The kernel's record order
    ///   within one drain is unspecified across both backends, and the drain-to-empty loop may span
    ///   multiple syscall batches within one invocation; per-arm decisions reading intermediate state
    ///   would strand the watcher under one ordering and recover under the other.
    ///
    /// `EINTR` is retried internally. Other syscall errors propagate; the caller logs at `error!`
    /// and exits the watcher loop. SIGHUP-only operation continues to work.
    fn drain_ready(&mut self) -> io::Result<bool>;
}

/// Multi-threaded probe worker pool.
///
/// `submit` is fire-and-forget; the response lands on the bin's `engine_inbound` channel as
/// `Input::ProbeResponse(...)`. `cancel` is best-effort: queued probes whose `(owner, correlation)`
/// pair no longer matches the prober's per-owner expectation are skipped silently at worker-recv
/// time. In-flight probes complete; the engine discards their responses via stale-correlation
/// discipline.
///
/// # Threading
///
/// `Send + Sync` so the bin can hold an `Arc<dyn Prober>` (or `Arc<WorkerProber>`) and share it
/// across threads. v1 issues every `submit` and `cancel` from the bin's engine driver thread (the
/// sole `StepOutput` forwarder); signal handlers route through channels and the shared shutdown flag
/// into the engine step, never directly into the prober. The trait bounds reserve the option of
/// future cross-thread sharing without breaking ABI; the implementation guarantees only that
/// single-submitter discipline. The discipline is the correctness floor, not an optimisation —
/// `submit` and `cancel` for the same owner do not commute (reordering loses the cancel and runs
/// the stale correlation).
pub trait Prober: Send + Sync {
    /// Queue a probe request. Returns immediately. The work item runs on a worker thread; the
    /// resulting [`ProbeResponse`] ships to the [`ProberResponseSender`] wired in at constructor
    /// time.
    fn submit(&self, req: ProbeRequest);

    /// Best-effort cancel of any *queued* probe for `owner`. In-flight probes are not interrupted;
    /// the engine drops their responses via stale-correlation discipline. `cancel` clears the owner's
    /// currently-expected correlation rather than blacklisting the owner: a subsequent `submit` for
    /// the same owner re-arms the expectation and runs normally.
    fn cancel(&self, owner: ProfileId);
}

/// Sink for probe responses produced by a [`Prober`] implementation.
///
/// The sensor crate owns *what* it delivers ([`ProbeResponse`]); the bin owns *where* it lands (the
/// engine's `Input::ProbeResponse(_)` channel). This trait is the seam: implementors translate the
/// sensor's response vocabulary into whatever transport the bin holds.
///
/// # Threading
///
/// `Send + Sync + 'static` so the pool can hold a single `Arc<dyn ProberResponseSender>` and share
/// it across every worker thread without re-cloning the underlying transport per worker. The inner
/// transport (a crossbeam `Sender`, an in-memory queue, a channel-multiplexer) is the implementor's
/// choice; the trait constrains only the wire vocabulary.
///
/// # Semantics
///
/// Fire-and-forget. A successful [`send`](Self::send) leaves no further obligation on the caller;
/// an [`Err`]([`SendError`]) means the consumer is gone (the engine driver dropped its receiver)
/// and the calling worker should exit its loop. The trait does not carry the rejected payload back
/// on error — workers do not retry, the bin owns shutdown-cause logging at the appropriate severity,
/// and dropping the response on the floor is the documented contract once the receiver disappears.
pub trait ProberResponseSender: Send + Sync + 'static {
    /// Deliver one probe response. Returns `Ok(())` on enqueue; `Err(SendError::Disconnected)` if
    /// the consumer is gone — at which point the caller (a worker) exits its loop.
    fn send(&self, response: ProbeResponse) -> Result<(), SendError>;
}

mod bind;
mod held;

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
mod kqueue;

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
pub use kqueue::{KqueueConfigWatcher, KqueueWatcher};

#[cfg(target_os = "linux")]
mod inotify;

#[cfg(target_os = "linux")]
pub use inotify::{InotifyConfigWatcher, InotifyWatcher};

mod prober;

pub use prober::{WALK_DESCRIPTORS, WorkerProber, default_concurrency};

#[cfg(feature = "testkit")]
pub mod testkit;

/// Concrete platform watcher type — chosen at compile time so the bin holds a typed value (no
/// `Box<dyn>` in the watcher hot loop).
///
/// One alias per backend, each `cfg`-gated to its target. Adding a backend is one block (alias +
/// module + `FsWatcher` impl), an arm of [`default_watcher`], and its target in the crate's gate.
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
pub type DefaultWatcher = KqueueWatcher;

#[cfg(target_os = "linux")]
pub type DefaultWatcher = InotifyWatcher;

/// What the platform's watcher spends of the process's descriptors, where a watch holds one.
///
/// The soft open-file limit it found, the one it left — raised to the most the kernel lets the
/// process hold — and the share of it the watcher's slots keep to. Each counts descriptors in effect:
/// a soft limit past the kernel's cap counts as the cap.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Descriptors {
    pub found: usize,
    pub left: usize,
    pub share: usize,
}

/// How many kernel watches a watcher holds, and of what share.
///
/// `share` is the most it keeps to where a watch spends a limit the process holds: a kqueue watch
/// holds a descriptor, past which a slot is refused. An inotify watch spends the kernel's own limit,
/// of which the watcher keeps no share.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct WatchCount {
    pub held: usize,
    pub share: Option<usize>,
}

impl Descriptors {
    /// The soft limit the process was started with, where the watcher raised it: the one a command
    /// it spawns is started with.
    #[must_use]
    pub const fn raised_from(self) -> Option<usize> {
        if self.left > self.found { Some(self.found) } else { None }
    }
}

/// Construct the platform's default watcher, and say what it spends of the process's descriptors.
///
/// A kqueue watch holds one: the soft open-file limit is raised to the most the kernel lets the
/// process hold, and the watcher keeps to the limit less `reserve`, the descriptors the rest of the
/// daemon may hold at once. An inotify watch holds none: nothing is raised or kept back, and nothing
/// is said.
///
/// Returns the same concrete type as [`DefaultWatcher`] — no trait-object overhead. See module docs
/// on [`FsWatcher`] for the invariants the returned watcher must uphold (`Send + AsFd`,
/// single-threaded `drain_ready` consumer driven by a reactor blocking on [`AsFd::as_fd`]).
pub fn default_watcher(reserve: usize) -> io::Result<(DefaultWatcher, Option<Descriptors>)> {
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    {
        let descriptors = kqueue::raise_open_file_limit(reserve)?;
        Ok((KqueueWatcher::new(descriptors.share)?, Some(descriptors)))
    }
    #[cfg(target_os = "linux")]
    {
        let _ = reserve;
        Ok((InotifyWatcher::new()?, None))
    }
}

/// Concrete platform config-watcher type — chosen at compile time so the bin holds a typed value
/// (no `Box<dyn>` in the auto-reload loop).
///
/// One alias per backend, each `cfg`-gated to its target. Adding a backend is one block (alias +
/// module + `ConfigWatcher` impl) and its target in the crate's gate; the factory below already
/// routes through this alias.
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
pub type DefaultConfigWatcher = KqueueConfigWatcher;

#[cfg(target_os = "linux")]
pub type DefaultConfigWatcher = InotifyConfigWatcher;

/// Construct the platform's default config-watcher for the supplied path.
///
/// Returns the same concrete type as [`DefaultConfigWatcher`] — no trait-object overhead. The watcher
/// canonicalises `path` once at construction; symlink retarget at the leaf (or any path-component
/// move) is a documented restart-required limitation.
///
/// On error (`canonicalize` failure / parent dir unreadable / kqueue or inotify init failure), the
/// bin warn-logs and continues without auto-reload — SIGHUP still works.
pub fn default_config_watcher(path: &Path) -> io::Result<DefaultConfigWatcher> {
    DefaultConfigWatcher::new(path)
}

#[cfg(test)]
mod tests {
    use super::{ProbeFailureExt, WatchFailureExt, uninterrupted};
    use specter_core::{ProbeFailure, WatchFailure};
    use std::io;

    /// An interruption is no answer: the call is made again until it answers, and its answer is the
    /// call's own, a failure as much as a success.
    #[test]
    fn an_interrupted_call_is_made_again_until_it_answers() {
        let interrupted = || Err(io::Error::from(io::ErrorKind::Interrupted));
        let mut script = [interrupted(), interrupted(), Ok(7)].into_iter();
        let answered = uninterrupted(|| script.next().expect("made again past its answer"));
        assert_eq!(answered.ok(), Some(7));

        let mut script =
            [interrupted(), Err(io::Error::from_raw_os_error(libc::EACCES))].into_iter();
        let refused = uninterrupted(|| script.next().expect("made again past its answer"));
        assert_eq!(refused.map_err(|e| e.raw_os_error()), Err(Some(libc::EACCES)));
    }

    /// A read that failed says one of two things: the daemon lacked a resource — nothing about the
    /// path, so the probe retries — or the path refused it. Want of kernel memory is the former.
    #[test]
    fn probe_classifier_tells_want_of_a_resource_from_a_refusal() {
        let class = |errno| ProbeFailure::from_io(&io::Error::from_raw_os_error(errno));
        for errno in [libc::EMFILE, libc::ENFILE, libc::ENOSPC, libc::ENOMEM, libc::EAGAIN] {
            assert_eq!(class(errno), ProbeFailure::Pressure { errno }, "errno {errno}");
        }
        for errno in [libc::EACCES, libc::EIO, libc::ELOOP, libc::ENOTDIR] {
            assert_eq!(class(errno), ProbeFailure::Denied { errno }, "errno {errno}");
        }
    }

    /// The watch side labels want of kernel memory as pressure too; the engine routes every watch
    /// failure alike, so the class is what `watch_op_rejected` reports.
    #[test]
    fn watch_classifier_labels_want_of_kernel_memory_as_pressure() {
        assert_eq!(
            WatchFailure::from_io(&io::Error::from_raw_os_error(libc::ENOMEM)),
            WatchFailure::Pressure { errno: libc::ENOMEM },
        );
    }
}
