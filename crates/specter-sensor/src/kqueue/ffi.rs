//! Thin libc wrappers — the lone `unsafe` surface in this module. Module-level
//! `#[allow(unsafe_code)]` keeps the audit boundary at the file edge; every direct syscall in the
//! kqueue backend lives here. Mirror of `crate::inotify::ffi`'s discipline.
//!
//! The surface is three-flavoured:
//!
//! - **kqueue primitives** ([`kqueue_new`], [`register_vnode`], [`kevent_drain`]). The `Kevent`
//!   newtype is `#[repr(transparent)]` so we can hand a `&mut [Kevent]` to `kevent(2)` as a `*mut
//!   libc::kevent`. Accessors return raw `flags` / `fflags` / `udata`; the `udata` token is opaque
//!   at this layer — consumers encode/decode at their own boundary.
//!
//! - **The path-to-FD primitive** ([`open_for_watch`]): open with the platform's "event-only" flag.
//!   The inotify backend's twin is `crate::inotify::ffi::open_o_path`; each keeps its backend's
//!   `unsafe` surface in one file.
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

#![allow(unsafe_code)]

use crate::uninterrupted;
use libc::{c_int, kevent, kqueue, timespec};
use std::ffi::CString;
use std::io::{self, Error};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// One `libc::kevent` slot. Constructed via `Kevent::zeroed()` for output arrays and via the per-op
/// builders (`vnode_register`, etc.) for input changes. Copy because `libc::kevent` is plain POD on
/// macOS / FreeBSD.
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

/// Register (or re-register) a vnode watch with the caller-supplied fflags mask, edge-triggered.
/// `udata` is an opaque correlation token; events round-trip it via [`Kevent::udata`] so the watcher
/// needs no fd↔id map. Callers should pick non-zero values — `udata == 0` is the "no payload"
/// sentinel reserved for kernel records that lose their payload (cancelled / dropped).
///
/// `fflags` is the caller's responsibility — the kqueue translator
/// (`super::translate::class_set_to_fflags`) is the single producer of the mask in the watcher's
/// `watch()` path. `EV_ADD` on an existing `(fd, EVFILT_VNODE)` entry overwrites the prior fflags
/// atomically.
pub(super) fn register_vnode(
    kq: &OwnedFd, target: BorrowedFd<'_>, udata: u64, fflags: u32,
) -> io::Result<()> {
    vnode_change(kq, target, udata, libc::EV_ADD | libc::EV_CLEAR, fflags)
}

#[allow(clippy::similar_names)]
fn vnode_change(
    kq: &OwnedFd, target: BorrowedFd<'_>, udata: u64, flags: u16, fflags: u32,
) -> io::Result<()> {
    let mut ev = Kevent::zeroed();
    // `OwnedFd::as_raw_fd` returns a non-negative `RawFd` by API contract (the type wraps an owned,
    // opened descriptor). The conversion to `usize` is therefore lossless. Panic on the unreachable
    // path rather than silently registering against fd 0 (stdin) — a misregistration there would
    // corrupt the watcher's view of every resource keyed at fd 0's slot.
    ev.0.ident = usize::try_from(target.as_raw_fd())
        .expect("OwnedFd::as_raw_fd is non-negative by API contract");
    ev.0.filter = libc::EVFILT_VNODE;
    ev.0.flags = flags;
    ev.0.fflags = fflags;
    ev.0.udata = udata as *mut _;
    kevent_change(kq, &ev.0)
}

/// Drain pending events into `out`. Retries on `EINTR`.
///
/// Non-blocking: passes a zero `timespec` (NOT a NULL pointer — that would block indefinitely, the
/// opposite of what the trait contract needs) so `kevent(2)` returns immediately whether or not
/// events are queued. The trait surface ([`crate::FsWatcher::drain_ready`]) wraps this in a
/// drain-to-empty loop that terminates when this returns `0`; callers block at the reactor level on
/// the kqueue's [`std::os::fd::AsFd`] surface, never inside this helper.
///
/// Returns the number of slots in `out` populated by the kernel.
pub(super) fn kevent_drain(kq: &OwnedFd, out: &mut [Kevent]) -> io::Result<usize> {
    let len_c: c_int = c_int::try_from(out.len()).unwrap_or(c_int::MAX);
    // SAFETY: `timespec` is plain POD — `tv_sec`/`tv_nsec` are integers. A zero bit pattern is
    // `{ tv_sec: 0, tv_nsec: 0 }`, the non-blocking signal documented for `kevent(2)`.
    let ts: timespec = unsafe { MaybeUninit::zeroed().assume_init() };
    loop {
        // SAFETY: `out` is a `&mut [Kevent]` of length `out.len()`; `Kevent` is
        // `#[repr(transparent)]` over `libc::kevent`, so the slice's start pointer is a valid `*mut
        // libc::kevent` for `len_c` elements. The kernel writes only the first `n` (returned) slots
        // and treats the rest as undefined; callers consume only `out[..n]`. `ts` is a stack binding
        // that outlives the syscall; `&ts` is a non-NULL pointer to a zero `timespec`.
        let n = unsafe {
            kevent(
                kq.as_raw_fd(),
                std::ptr::null(),
                0,
                out.as_mut_ptr().cast::<libc::kevent>(),
                len_c,
                std::ptr::from_ref(&ts),
            )
        };
        if n >= 0 {
            // n was non-negative; cast to usize is exact.
            return Ok(usize::try_from(n).unwrap_or(0));
        }
        let e = Error::last_os_error();
        if e.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(e);
    }
}

/// Apply one vnode change (register / disable / enable). Single-shot: `kevent` with `nchanges = 1`
/// and `nevents = 0`, made again where interrupted.
fn kevent_change(kq: &OwnedFd, ev: &libc::kevent) -> io::Result<()> {
    uninterrupted(|| {
        // SAFETY: `ev` is a valid `*const libc::kevent` (single element); `nchanges = 1`, `nevents =
        // 0`, so the kernel reads but does not write. `timeout = NULL` makes the call non-blocking
        // for changes.
        let n = unsafe {
            kevent(
                kq.as_raw_fd(),
                std::ptr::from_ref(ev),
                1,
                std::ptr::null_mut(),
                0,
                std::ptr::null(),
            )
        };
        if n < 0 { Err(Error::last_os_error()) } else { Ok(()) }
    })
}

/// Open `path` with the kqueue-friendly flag set for the current target, made again where
/// interrupted. macOS uses `O_EVTONLY` (Darwin-private flag for "open for event monitoring only" —
/// won't pin the file against `unlink`); FreeBSD falls back to `O_RDONLY`. Both unconditionally apply
/// `O_NOFOLLOW` — a symlink fails the open rather than being followed. v1 has no follow-symlinks
/// opt-in. Both close on exec: every command the daemon spawns would otherwise inherit one descriptor
/// per watched entry. Both open non-blocking: a bind opens no FIFO it has looked at, but one made
/// at the name in the instant between would otherwise make the `open` wait for a writer on the thread
/// that applies every watch op; the descriptor is only registered and `fstat`ed, so nothing else
/// reads the flag.
///
/// Errors propagate verbatim: `EMFILE` / `ENFILE` want of a descriptor, `ENOENT` nothing at the name,
/// `EACCES` an entry the daemon may not open, `ELOOP` a symlink (`EMLINK` on FreeBSD).
pub(super) fn open_for_watch(path: &Path) -> io::Result<OwnedFd> {
    let cstr = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::other("path contains NUL byte"))?;

    #[cfg(target_os = "macos")]
    let access = libc::O_EVTONLY;

    #[cfg(target_os = "freebsd")]
    let access = libc::O_RDONLY;

    let flags = access | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;

    uninterrupted(|| {
        // SAFETY: `cstr` is a valid NUL-terminated C string for the duration of the call; `flags`
        // is a valid `O_*` bit set. `open` returns a non-negative fd or -1 on error.
        let raw = unsafe { libc::open(cstr.as_ptr(), flags) };
        if raw < 0 {
            return Err(Error::last_os_error());
        }
        // SAFETY: `raw >= 0` ⇒ `open` handed us a fresh fd we now own.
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
        let ev = Kevent::zeroed();
        // `EVFILT_*` constants are negative on macOS / FreeBSD; zero is a valid (and unused) bit
        // pattern that we never treat as a real filter, confirming the zero-init is "untriggered".
        // `udata` of zero is the "no payload" sentinel — consumers skip the event on a zero
        // round-trip.
        assert_eq!(ev.fflags(), 0);
        assert_eq!(ev.udata(), 0, "zero-init udata round-trips to zero");
    }

    /// `kevent_drain` on an empty queue must return promptly: the zero `timespec` armed inside makes
    /// `kevent(2)` return immediately with `0` events. Pins the non-blocking contract — a regression
    /// that swapped the zero `timespec` for a NULL pointer (the historical "block forever" sentinel)
    /// would deadlock here on a fresh kqueue, and any non-zero `timespec` would force a deliberate
    /// sleep.
    #[test]
    fn kevent_drain_empty_queue_returns_promptly() {
        let kq = kqueue_new().expect("kqueue");
        let mut out = [Kevent::zeroed(); 4];
        let start = Instant::now();
        let n = kevent_drain(&kq, &mut out).expect("drain ok");
        let elapsed = start.elapsed();
        assert_eq!(n, 0, "no events were registered");
        assert!(
            elapsed < Duration::from_millis(100),
            "non-blocking drain must return promptly; took {elapsed:?}"
        );
    }
}
