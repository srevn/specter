//! `specter-sensor` — dual-backend Watcher (kqueue / inotify) + Prober pool. The traits are
//! platform-agnostic; the backend implementations are `#[cfg]`-gated modules (kqueue on BSD / macOS,
//! inotify on Linux).

// A watcher is kqueue's (macOS, FreeBSD) or inotify's (Linux). The crate states its targets here,
// once: elsewhere a build would stop at the `DefaultWatcher` alias, saying nothing of why, and no
// module carries a gate the crate already states.
#[cfg(not(any(target_os = "macos", target_os = "freebsd", target_os = "linux")))]
compile_error!("specter-sensor requires a watcher: kqueue (macOS / freebsd) or inotify (linux)");

use specter_core::{ProbeRequest, WatchId};
use std::io;
use std::os::fd::AsFd;
use std::time::Duration;

// Re-exported alongside the traits so a caller names what a watch and a read meet (`WatchFailure`,
// `ProbeFailure`) via one crate path. The `pub use` doubles as the in-module import the definitions
// below need. `ProbeResponse` is the payload [`ProbeResponseSender::send`] carries, and
// `WatcherEvent` what [`FsWatcher::drain_ready`] fills — re-exported so implementors don't have to
// reach across the `specter_core` crate boundary to name the type. [`SendError`] is the
// workspace-shared sender error — re-exported so `sensor::SendError` is a stable path for callers.
// [`Watcher`] is [`FsWatcher`]'s supertrait, which a caller brings into scope to ask a watcher of a
// concrete type for a watch.
pub use specter_core::{
    ProbeFailure, ProbeResponse, SendError, WatchFailure, Watcher, WatcherEvent,
};

/// Sensor-side extension on [`ProbeFailure`] that classifies an `io::Error` from a read: any a probe
/// makes, a watcher's look ([`Watcher::look`]), and what a bind reads of its name. `core` may not
/// name `libc`, so the errno match lives here.
pub(crate) trait ProbeFailureExt: Sized {
    /// Want of a resource, or a refusal by the path; `None` where the read found nothing at its name:
    /// no entry, a component on the way that is no directory, or a link on the way that loops. An
    /// open that follows no link says one at the name by the same `ELOOP`, or by `EMLINK` on FreeBSD
    /// (`sys/kern/vfs_vnops.c vn_open_vnode`): kqueue's bind opens what it has just looked at, so a
    /// link there has taken the name from what the look found.
    ///
    /// # Preconditions
    ///
    /// The error comes from a read — an `lstat`, an open, a directory's next entry — so `ENOSPC` is
    /// never a full disk: a read writes nothing. And the read was made through `uninterrupted`, or
    /// by std, so the error is never an interruption.
    fn from_io(error: &io::Error) -> Option<Self>;
}

impl ProbeFailureExt for ProbeFailure {
    fn from_io(error: &io::Error) -> Option<Self> {
        match error.raw_os_error() {
            Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP | libc::EMLINK) => None,
            Some(
                errno @ (libc::EMFILE | libc::ENFILE | libc::ENOSPC | libc::ENOMEM | libc::EAGAIN),
            ) => Some(Self::Pressure { errno }),
            other => Some(Self::Denied { errno: other.unwrap_or(libc::EIO) }),
        }
    }
}

/// What `call` answers once the kernel does not interrupt it. An interruption says nothing of what
/// was read, so it is no answer: the call is made again, as std makes `open` again, for as long as
/// it is interrupted.
pub(crate) fn uninterrupted<T>(mut call: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    loop {
        match call() {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            answer => return answer,
        }
    }
}

/// What the driver asks of a watcher the engine puts its watches through ([`Watcher`]): its
/// descriptor, its pace, and the drain of what the watches told.
///
/// Its calls are the whole of its protocol: no call silences a standing watch, and whether an event
/// counts is the engine's to decide.
///
/// One thread owns the watcher and makes every call, the engine's and the driver's: the watcher keeps
/// no synchronization. No call waits for a record: that thread waits for one on [`AsFd::as_fd`],
/// and [`drain_ready`](Self::drain_ready) with nothing queued returns nothing, so it may drain
/// whatever ended the wait. A call can still wait, and the thread with it, for the file system of a
/// name it looks at, and on Linux for the lock of a directory other programs work in.
///
/// # `AsFd` contract
///
/// The descriptor is the kernel's queue, the same one for as long as the watcher lives, and it reads
/// ready for as long as a record is queued: from the first that comes to the drain that takes the
/// last. A record the watcher reads off its queue inside a call leaves none there:
/// [`owes`](Self::owes) says one is held.
pub trait FsWatcher: Watcher + AsFd {
    /// How long a reader may leave this watcher's queue unread while records keep arriving, and lose
    /// none: a busy watcher is read once a pace, not at every record it raises. Zero: at every
    /// record.
    const PACE: Duration;

    /// Whether the watcher holds what no queued record announces, for the next
    /// [`drain_ready`](Self::drain_ready) to hand over: records a call read off its queue.
    fn owes(&self) -> bool;

    /// How many kernel watches it holds, and of what share ([`WatchCount`]).
    fn count(&self) -> WatchCount;

    /// Read every record queued on the kqueue or inotify fd as the call begins, and push the
    /// [`WatcherEvent`]s they make into `out`, with those of the records a call read since the last
    /// drain. Returns how many records were read since the last drain, whether or not one made an
    /// event.
    ///
    /// # What it leaves queued
    ///
    /// Nothing that was there as it began: whoever drains has read a command's end or a walk's answer
    /// first, and takes what the records tell for older than that; one left behind would be taken
    /// for newer. What comes while it reads it may leave, for the descriptor stays ready by it: a
    /// drain that had to come to an empty queue would never come back under writers that refill it
    /// as fast as it reads.
    ///
    /// # One event a slot
    ///
    /// Each kernel backend is done reading before it makes an event: a slot's records make at most
    /// one [`Fs`](WatcherEvent::Fs) event a drain, judged once against what the drain finds of its
    /// object, whatever order the kernel queued them in. The slots' events come in the order the
    /// slots were first named, and an [`Overflow`](WatcherEvent::Overflow) after them, once. A slot
    /// whose event ends its watch holds none once it is told
    /// ([`FsEvent::ends_watch`](specter_core::FsEvent::ends_watch)).
    ///
    /// # Errors
    ///
    /// `EINTR` is retried inside the FFI helpers. Any other syscall error ends the drain mid-stream
    /// and is returned as the call gave it; `out` may be partially populated on `Err`. The caller
    /// treats any `Err` as terminal for the watcher.
    fn drain_ready(&mut self, out: &mut Vec<WatcherEvent>) -> io::Result<usize>;
}

/// Multi-threaded probe worker pool.
///
/// `submit` is fire-and-forget; the response goes to the prober's [`ProbeResponseSender`]. `cancel`
/// is best-effort: queued probes whose `(owner, correlation)` pair no longer matches the prober's
/// per-owner expectation are skipped silently at worker-recv time. In-flight probes complete; the
/// engine discards their responses via stale-correlation discipline.
///
/// Its one owner makes each call in the order the steps emitted them: `submit` and `cancel` for the
/// same owner do not commute (reordering loses the cancel and runs the stale correlation).
pub trait Prober {
    /// Queue a probe request. Returns immediately. The work item runs on a worker thread; the
    /// resulting [`ProbeResponse`] ships to the [`ProbeResponseSender`] wired in at constructor time.
    fn submit(&mut self, request: ProbeRequest);

    /// Best-effort cancel of any *queued* probe for `owner`. In-flight probes are not interrupted;
    /// the engine drops their responses via stale-correlation discipline. `cancel` clears the owner's
    /// currently-expected correlation rather than blacklisting the owner: a subsequent `submit` for
    /// the same owner re-arms the expectation and runs normally.
    fn cancel(&mut self, owner: WatchId);
}

/// Sink for probe responses produced by a [`Prober`] implementation.
///
/// The sensor crate owns *what* it delivers ([`ProbeResponse`]); the bin owns *where* it lands, and
/// implements this trait over its transport.
///
/// # Threading
///
/// `Send + Sync + 'static` so the pool's worker threads can share one sink. The inner transport (a
/// crossbeam `Sender`, an in-memory queue, a channel-multiplexer) is the implementor's choice; the
/// trait constrains only the wire vocabulary.
///
/// # Semantics
///
/// Fire-and-forget. A successful [`send`](Self::send) leaves no further obligation on the caller;
/// an [`Err`]([`SendError`]) means the consumer is gone (the engine driver dropped its receiver)
/// and the calling worker should exit its loop. The trait does not carry the rejected payload back
/// on error — workers do not retry, the bin owns shutdown-cause logging at the appropriate severity,
/// and dropping the response on the floor is the documented contract once the receiver disappears.
pub trait ProbeResponseSender: Send + Sync + 'static {
    /// Deliver one probe response. Returns `Ok(())` on enqueue; `Err(SendError)` if the consumer is
    /// gone — at which point the caller (a worker) exits its loop.
    fn send(&self, response: ProbeResponse) -> Result<(), SendError>;
}

mod bind;
mod held;

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
mod kqueue;

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
pub use kqueue::KqueueWatcher;

#[cfg(target_os = "linux")]
mod inotify;

#[cfg(target_os = "linux")]
pub use inotify::InotifyWatcher;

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

#[cfg(test)]
mod tests {
    use super::{ProbeFailureExt, uninterrupted};
    use specter_core::ProbeFailure;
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

    /// A read that failed says one of three things: nothing is at its name; the daemon lacked a
    /// resource — nothing about the path, so the probe retries; or the path refused it. Want of
    /// kernel memory is a want of a resource.
    #[test]
    fn probe_classifier_tells_absence_want_of_a_resource_and_a_refusal_apart() {
        let class = |errno| ProbeFailure::from_io(&io::Error::from_raw_os_error(errno));
        for errno in [libc::ENOENT, libc::ENOTDIR, libc::ELOOP, libc::EMLINK] {
            assert_eq!(class(errno), None, "errno {errno}");
        }
        for errno in [libc::EMFILE, libc::ENFILE, libc::ENOSPC, libc::ENOMEM, libc::EAGAIN] {
            assert_eq!(class(errno), Some(ProbeFailure::Pressure { errno }), "errno {errno}");
        }
        for errno in [libc::EACCES, libc::EIO] {
            assert_eq!(class(errno), Some(ProbeFailure::Denied { errno }), "errno {errno}");
        }
    }
}
