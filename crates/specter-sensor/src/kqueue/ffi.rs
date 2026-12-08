//! The kqueue backend's syscalls, each behind a safe fn: the backend's one `unsafe` surface, which
//! the module's expectation of `unsafe_code` covers whole, so code that makes no call lives
//! elsewhere. Mirror of `crate::inotify::ffi`'s discipline.
//!
//! The surface is three-flavoured:
//!
//! - **kqueue primitives** ([`kqueue_new`], [`register_vnode`], [`kevent_drain`]). The `Kevent`
//!   newtype is `#[repr(transparent)]` so we can hand a `&mut [Kevent]` to `kevent(2)` as a `*mut
//!   libc::kevent`. Accessors return raw `fflags` / `udata`; the `udata` token is opaque at this
//!   layer — consumers encode/decode at their own boundary.
//!
//! - **The opens** ([`open_for_watch`], [`open_for_watch_at`]): a path, or a name in a directory a
//!   descriptor holds, opened with the platform's "event-only" flag. The inotify backend's twin is
//!   `crate::inotify::ffi::open_o_path`; each keeps its backend's `unsafe` surface in one file.
//!
//! - **The open-file limit** ([`open_file_limit`], [`set_open_file_limit`],
//!   [`max_files_per_process`]): what the process may hold, which a watch spends one of.
//!
//! ## Non-blocking discipline
//!
//! [`kevent_drain`] passes a zero `timespec` so `kevent(2)` returns immediately whether or not events
//! are queued. The trait surface ([`crate::FsWatcher::drain_ready`]) wraps this in a drain-to-empty
//! loop; callers block at the reactor level on [`std::os::fd::AsFd::as_fd`] of the watcher, never
//! inside the FFI.

#![expect(unsafe_code, reason = "the kqueue backend makes its syscalls here, behind safe fns")]

use crate::uninterrupted;
use libc::{c_int, kevent, kqueue, timespec};
use std::ffi::{CStr, CString};
use std::io::{self, Error};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// One `libc::kevent` slot, zeroed for a drain's output and for [`register_vnode`]'s change. Copy
/// because `libc::kevent` is plain POD on macOS / FreeBSD.
#[derive(Copy, Clone, Debug)]
#[repr(transparent)]
pub(super) struct Kevent(libc::kevent);

impl Kevent {
    pub(super) const fn zeroed() -> Self {
        // SAFETY: `libc::kevent` is plain old data — every field is an integer or a pointer. Zero
        // is a valid bit pattern for all.
        Self(unsafe { MaybeUninit::zeroed().assume_init() })
    }

    pub(super) const fn fflags(&self) -> u32 {
        self.0.fflags
    }

    /// Raw correlation token attached at registration time. The FFI treats `udata` as opaque;
    /// consumers encode/decode it at their own boundary. `udata == 0` is the "no payload" sentinel
    /// — consumers treat a zero round-trip as a dropped event and reserve non-zero values for live
    /// dispatch.
    pub(super) fn udata(&self) -> u64 {
        self.0.udata as u64
    }
}

/// `kqueue(2)`. Fresh queue fd; owned by the watcher and exposed to its reactor through the
/// [`std::os::fd::AsFd`] supertrait.
pub(super) fn kqueue_new() -> io::Result<OwnedFd> {
    // SAFETY: kqueue() takes no arguments and returns a fresh fd or -1.
    let raw = unsafe { kqueue() };
    if raw < 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: `raw >= 0` ⇒ `kqueue` returned a fresh fd we now own.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

/// Register (or re-register) a vnode watch with the caller-supplied fflags mask, edge-triggered,
/// made again where interrupted. `udata` is an opaque correlation token; events round-trip it via
/// [`Kevent::udata`] so the watcher needs no fd↔id map. Callers should pick non-zero values —
/// `udata == 0` is the "no payload" sentinel reserved for kernel records that lose their payload
/// (cancelled / dropped). `EV_ADD` on an existing `(fd, EVFILT_VNODE)` entry overwrites the prior
/// fflags atomically.
pub(super) fn register_vnode(
    kqueue: &OwnedFd, fd: BorrowedFd<'_>, udata: u64, fflags: u32,
) -> io::Result<()> {
    let mut change = Kevent::zeroed();
    // A negative descriptor is no descriptor: panic rather than register fd 0's.
    change.0.ident =
        usize::try_from(fd.as_raw_fd()).expect("BorrowedFd::as_raw_fd is non-negative");
    change.0.filter = libc::EVFILT_VNODE;
    change.0.flags = libc::EV_ADD | libc::EV_CLEAR;
    change.0.fflags = fflags;
    change.0.udata = udata as *mut _;
    uninterrupted(|| {
        // SAFETY: `change` is one valid `libc::kevent`, which the kernel reads and does not write:
        // `nchanges = 1`, `nevents = 0`. A NULL timeout makes the call non-blocking for changes.
        let answered = unsafe {
            kevent(
                kqueue.as_raw_fd(),
                &raw const change.0,
                1,
                std::ptr::null_mut(),
                0,
                std::ptr::null(),
            )
        };
        if answered < 0 { Err(Error::last_os_error()) } else { Ok(()) }
    })
}

/// Drain pending events into `out`, made again where interrupted.
///
/// Non-blocking: passes a zero `timespec` (NOT a NULL pointer — that would block indefinitely, the
/// opposite of what the trait contract needs) so `kevent(2)` returns immediately whether or not
/// events are queued; callers block at the reactor level on the kqueue's [`std::os::fd::AsFd`]
/// surface, never inside this helper.
///
/// Returns the number of slots in `out` populated by the kernel.
pub(super) fn kevent_drain(kqueue: &OwnedFd, out: &mut [Kevent]) -> io::Result<usize> {
    let len: c_int = c_int::try_from(out.len()).unwrap_or(c_int::MAX);
    let timeout = timespec { tv_sec: 0, tv_nsec: 0 };
    uninterrupted(|| {
        // SAFETY: `out` is a `&mut [Kevent]` of length `out.len()`; `Kevent` is
        // `#[repr(transparent)]` over `libc::kevent`, so the slice's start pointer is a valid `*mut
        // libc::kevent` for `len` elements. The kernel writes only the first `count` (returned) slots
        // and treats the rest as undefined; callers consume only `out[..count]`. `timeout` is a stack
        // binding that outlives the syscall.
        let count = unsafe {
            kevent(
                kqueue.as_raw_fd(),
                std::ptr::null(),
                0,
                out.as_mut_ptr().cast::<libc::kevent>(),
                len,
                &raw const timeout,
            )
        };
        // A negative count is the call failing, as `errno` says.
        usize::try_from(count).map_err(|_| Error::last_os_error())
    })
}

/// The flags a watch opens what it watches with, for the current target. macOS uses `O_EVTONLY`
/// (Darwin-private flag for "open for event monitoring only" — won't pin the file against `unlink`);
/// FreeBSD falls back to `O_RDONLY`. Both unconditionally apply `O_NOFOLLOW` — a symlink fails the
/// open rather than being followed; no setting follows one. Both close on exec: every command the
/// daemon spawns would otherwise inherit one descriptor per watched entry. Both open non-blocking:
/// a bind opens no FIFO it has looked at, but one made at the name in the instant between would
/// otherwise make the `open` wait for a writer on the thread that applies every watch op; the
/// descriptor is only registered and `fstat`ed, so nothing else reads the flag.
#[cfg(target_os = "macos")]
const OPEN_FLAGS: c_int = libc::O_EVTONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
#[cfg(target_os = "freebsd")]
const OPEN_FLAGS: c_int = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;

/// Open `path` with [`OPEN_FLAGS`], made again where interrupted.
///
/// Errors propagate verbatim: `EMFILE` / `ENFILE` want of a descriptor, `ENOENT` nothing at the name,
/// `EACCES` an entry the daemon may not open, `ELOOP` a symlink (`EMLINK` on FreeBSD).
pub(super) fn open_for_watch(path: &Path) -> io::Result<OwnedFd> {
    let cstr = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::other("path contains NUL byte"))?;
    uninterrupted(|| {
        // SAFETY: `cstr` is a valid NUL-terminated C string for the duration of the call. `open`
        // returns a non-negative fd or -1 on error.
        let raw = unsafe { libc::open(cstr.as_ptr(), OPEN_FLAGS) };
        if raw < 0 {
            return Err(Error::last_os_error());
        }
        // SAFETY: `raw >= 0` ⇒ `open` handed us a fresh fd we now own.
        Ok(unsafe { OwnedFd::from_raw_fd(raw) })
    })
}

/// Open `name` in the directory `dir` holds, as [`open_for_watch`] opens a path: the entry the name
/// holds now, wherever the directory has moved since `dir` was opened.
pub(super) fn open_for_watch_at(dir: BorrowedFd<'_>, name: &CStr) -> io::Result<OwnedFd> {
    uninterrupted(|| {
        // SAFETY: `name` is a valid NUL-terminated C string for the duration of the call, and `dir`
        // an open descriptor. `openat` returns a non-negative fd or -1 on error.
        let raw = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), OPEN_FLAGS) };
        if raw < 0 {
            return Err(Error::last_os_error());
        }
        // SAFETY: `raw >= 0` ⇒ `openat` handed us a fresh fd we now own.
        Ok(unsafe { OwnedFd::from_raw_fd(raw) })
    })
}

/// `getrlimit(RLIMIT_NOFILE)`: the process's open-file limit.
pub(super) fn open_file_limit() -> io::Result<libc::rlimit> {
    let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: `limit` is a live `rlimit` the call writes.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) } == 0 {
        Ok(limit)
    } else {
        Err(Error::last_os_error())
    }
}

/// `setrlimit(RLIMIT_NOFILE, limit)`.
pub(super) fn set_open_file_limit(limit: &libc::rlimit) -> io::Result<()> {
    // SAFETY: `limit` is a live `rlimit` the call reads.
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, limit) } == 0 {
        Ok(())
    } else {
        Err(Error::last_os_error())
    }
}

/// `kern.maxfilesperproc`: the most descriptors the kernel lets one process hold, whatever its soft
/// limit reads.
pub(super) fn max_files_per_process() -> io::Result<c_int> {
    let mut most: c_int = 0;
    let mut len = std::mem::size_of::<c_int>();
    // SAFETY: the name is a NUL-terminated string, and `most` a live `c_int` the call writes no more
    // than `len` bytes of; no new value is passed.
    let answered = unsafe {
        libc::sysctlbyname(
            c"kern.maxfilesperproc".as_ptr(),
            (&raw mut most).cast(),
            &raw mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if answered == 0 { Ok(most) } else { Err(Error::last_os_error()) }
}

#[cfg(test)]
mod tests {
    use super::{Kevent, kevent_drain, kqueue_new, open_for_watch};
    use nix::fcntl::{FcntlArg, FdFlag, fcntl};
    use std::time::{Duration, Instant};

    /// A FIFO with no writer opens at once: the open is non-blocking, so a FIFO made at a name in
    /// the instant after a bind looked at it cannot hold the thread that applies the watch ops.
    #[test]
    fn open_for_watch_of_a_fifo_with_no_writer_returns_at_once() {
        let dir = tempfile::tempdir().expect("tempdir");
        let fifo = dir.path().join("fifo");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRWXU).expect("mkfifo");
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(open_for_watch(&fifo).map(drop));
        });
        let opened = rx.recv_timeout(Duration::from_secs(5)).expect("the open returns at once");
        assert!(opened.is_ok(), "{opened:?}");
    }

    #[test]
    fn open_for_watch_closes_on_exec() {
        let dir = tempfile::tempdir().expect("tempdir");
        let fd = open_for_watch(dir.path()).expect("open the watched directory");
        let flags = FdFlag::from_bits_truncate(fcntl(&fd, FcntlArg::F_GETFD).expect("F_GETFD"));
        assert!(flags.contains(FdFlag::FD_CLOEXEC), "a command would inherit it");
    }

    #[test]
    fn kevent_zeroed_is_default_state() {
        let kevent = Kevent::zeroed();
        // `EVFILT_*` constants are negative on macOS / FreeBSD; zero is a valid (and unused) bit
        // pattern that we never treat as a real filter, confirming the zero-init is "untriggered".
        // `udata` of zero is the "no payload" sentinel — consumers skip the event on a zero
        // round-trip.
        assert_eq!(kevent.fflags(), 0);
        assert_eq!(kevent.udata(), 0, "zero-init udata round-trips to zero");
    }

    /// `kevent_drain` on an empty queue must return promptly: the zero `timespec` armed inside makes
    /// `kevent(2)` return immediately with `0` events. Pins the non-blocking contract — a regression
    /// that swapped the zero `timespec` for a NULL pointer (the historical "block forever" sentinel)
    /// would deadlock here on a fresh kqueue, and any non-zero `timespec` would force a deliberate
    /// sleep.
    #[test]
    fn kevent_drain_empty_queue_returns_promptly() {
        let kqueue = kqueue_new().expect("kqueue");
        let mut out = [Kevent::zeroed(); 4];
        let start = Instant::now();
        let filled = kevent_drain(&kqueue, &mut out).expect("drain ok");
        let elapsed = start.elapsed();
        assert_eq!(filled, 0, "no events were registered");
        assert!(
            elapsed < Duration::from_millis(100),
            "non-blocking drain must return promptly; took {elapsed:?}"
        );
    }
}
