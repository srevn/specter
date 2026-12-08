//! The inotify backend's syscalls, each behind a safe fn: the backend's one `unsafe` surface, which
//! the module's expectation of `unsafe_code` covers whole, so code that makes no call lives
//! elsewhere. Mirror of `crate::kqueue::ffi`'s discipline.
//!
//! ## CLOEXEC discipline
//!
//! The inotify fd opened here carries `IN_CLOEXEC`. The actuator's spawn path uses fork+exec
//! ([`crate::FsWatcher`] coexists in the same process); a leaked `inotify_fd` would prevent
//! kernel-side cleanup at watcher drop (per `inotify(7)`, every per-watch descriptor is reaped only
//! when the last fd reference closes).
//!
//! ## Non-blocking discipline
//!
//! `inotify_init1(IN_NONBLOCK)` arms the inotify fd as non-blocking so [`read_inotify`] returns
//! `Ok(0)` on `EAGAIN` (empty queue) and never wedges the calling thread. The trait surface
//! ([`crate::FsWatcher::drain_ready`]) wraps this in a drain-to-empty loop that terminates on
//! `Ok(0)`; callers block at the reactor level on [`std::os::fd::AsFd::as_fd`] of the watcher, never
//! inside the FFI.

#![expect(unsafe_code, reason = "the inotify backend makes its syscalls here, behind safe fns")]

use crate::uninterrupted;
use libc::{self, IN_CLOEXEC, IN_NONBLOCK, c_int, c_void};
use std::ffi::{CStr, CString};
use std::io::{self, Error, Write};
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// Convert a `Path` into a NUL-terminated C string for syscalls. Embedded NULs (impossible from a
/// real Linux path component but defensible from fuzzed input) surface as a typed `io::Error::other`.
/// The watcher's trait wrapper classifies that as [`crate::WatchFailure::Invariant`] (errno = 0 hits
/// the `_` arm in `WatchFailureExt::from_io`), which is the correct routing — a NUL-bearing path is
/// a programmer / config error, not a kernel-pressure or path-fatal signal.
fn path_to_cstring(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| Error::other("path contains an interior NUL byte"))
}

/// Create an inotify instance with `IN_NONBLOCK | IN_CLOEXEC`.
///
/// `IN_NONBLOCK` lets the watcher's drain-to-empty loop terminate on `Ok(0)` (kernel reports `EAGAIN`
/// on an empty queue) instead of blocking the calling thread; `IN_CLOEXEC` plugs the fork+exec leak
/// (see module docs).
pub(super) fn inotify_init() -> io::Result<OwnedFd> {
    // SAFETY: `inotify_init1` returns a fresh non-negative fd or -1. The flag set is a valid bit-or
    // of two libc constants. No memory or fd ownership crosses the boundary.
    let raw = unsafe { libc::inotify_init1(IN_NONBLOCK | IN_CLOEXEC) };
    if raw < 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: `raw >= 0` ⇒ the kernel handed us a fresh owned fd.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

/// Add or replace a watch on `path` with the supplied `mask`.
///
/// Per `inotify(7)`:
/// - "If the pathname referred to by pathname is already being watched, then the existing watch is
///   updated (and `IN_MASK_CREATE` is not used)."
/// - The returned `wd` is non-negative on success; on update of an existing path the kernel returns
///   the same `wd`, on a path resolving to a different inode it returns a fresh `wd`.
pub(super) fn inotify_add_watch(inotify_fd: &OwnedFd, path: &Path, mask: u32) -> io::Result<c_int> {
    let cstr = path_to_cstring(path)?;
    uninterrupted(|| {
        // SAFETY: `cstr` is a valid NUL-terminated C string for the duration of the call (lifetime
        // extends to the `?`-returning paths above); `mask` is a valid `IN_*` bit set; `inotify_fd`
        // is a valid open inotify_fd.
        let wd = unsafe { libc::inotify_add_watch(inotify_fd.as_raw_fd(), cstr.as_ptr(), mask) };
        if wd < 0 { Err(Error::last_os_error()) } else { Ok(wd) }
    })
}

/// Add or replace a watch on the inode referred to by `fd`, via the kernel's `/proc/self/fd/N`
/// magic-symlink resolution.
///
/// Fused variant of [`inotify_add_watch`] that closes the TOCTOU window between [`open_o_path`] and
/// the watch install: the caller's `O_PATH` fd binds to a specific inode at open time, and
/// `inotify_add_watch` on the procfs path resolves to that exact inode regardless of intervening
/// renames at the original pathname.
///
/// Stack-formats the procfs path into a fixed-size buffer — no heap allocation on the hot path. The
/// magic-symlink resolution is an FFI concern (mirror of `crate::kqueue::ffi::register_vnode`'s
/// fd-bound registration), not a watcher concern; callers hand over the `O_PATH` fd plus mask and
/// read back the watch descriptor.
///
/// Returns the watch descriptor on success, matching [`inotify_add_watch`]'s contract, the call made
/// again where interrupted. The realistic error set is `EACCES` (no `inotify(7)` permission on the
/// inode), `ENOSPC` (`/proc/sys/fs/inotify/max_user_watches` exceeded), `ENOMEM`; and `ENOENT` where
/// `/proc` is not mounted, which says nothing of the watched name.
pub(super) fn inotify_add_watch_fd(
    inotify_fd: &OwnedFd, fd: BorrowedFd<'_>, mask: u32,
) -> io::Result<c_int> {
    let mut buf = [0u8; PROC_FD_PATH_BUF];
    let cstr = format_proc_fd_path(&mut buf, fd.as_raw_fd());
    uninterrupted(|| {
        // SAFETY: `cstr.as_ptr()` is a valid `*const c_char` for the duration of the syscall (`buf`
        // lives on the stack across this call); `mask` is a valid `IN_*` bit set; `inotify_fd` is a
        // valid open inotify_fd.
        let wd = unsafe { libc::inotify_add_watch(inotify_fd.as_raw_fd(), cstr.as_ptr(), mask) };
        if wd < 0 { Err(Error::last_os_error()) } else { Ok(wd) }
    })
}

/// The longest procfs path of a descriptor and its NUL: a descriptor is a non-negative `c_int`, `i32`
/// on every Linux target, so its digits are at most `i32::MAX`'s ten.
const PROC_FD_PATH_BUF: usize = "/proc/self/fd/".len() + "2147483647".len() + 1;

/// Format `/proc/self/fd/<fd>` into the start of `buf` and return a borrowed [`CStr`] view of the
/// populated prefix.
///
/// Panics on a negative fd — [`OwnedFd::as_raw_fd`] is non-negative by API contract, so a panic here
/// is a structural break: the path of none would answer `ENOENT`, which says `/proc` is not mounted
/// ([`inotify_add_watch_fd`]).
fn format_proc_fd_path(buf: &mut [u8; PROC_FD_PATH_BUF], fd: RawFd) -> &CStr {
    let fd = u32::try_from(fd).expect("OwnedFd::as_raw_fd is non-negative by API contract");
    let mut rest = &mut buf[..];
    write!(rest, "/proc/self/fd/{fd}\0").expect("the longest path fits the buffer");
    CStr::from_bytes_until_nul(buf).expect("the path ends in the NUL written after it")
}

/// Remove the watch identified by `wd`.
///
/// Per `inotify(7)`, the kernel queues `IN_IGNORED` for the wd before freeing the descriptor on the
/// per-instance `idr`. Callers must drop any pre-existing events queued on `wd` until `IN_IGNORED`
/// is observed: the descriptor can come back at the counter's wrap.
///
/// `EINVAL` from a stale wd (the inode was already deleted, kernel already reaped) is not an error:
/// caller treats as "already gone."
pub(super) fn inotify_rm_watch(inotify_fd: &OwnedFd, wd: c_int) -> io::Result<()> {
    // SAFETY: `inotify_fd` is a valid open inotify_fd; `wd` is a `c_int` payload the kernel either
    // accepts (returns 0) or rejects with `EINVAL`.
    let answered = unsafe { libc::inotify_rm_watch(inotify_fd.as_raw_fd(), wd) };
    if answered < 0 {
        return Err(Error::last_os_error());
    }
    Ok(())
}

/// Read pending inotify records into `buf`, made again where interrupted.
///
/// `EAGAIN` (kernel's `IN_NONBLOCK` short-circuit on an empty queue) returns `Ok(0)` rather than an
/// error — consistent with kqueue's "no events available" outcome.
///
/// Truncated records are impossible on this code path: the kernel returns `EINVAL` if `buf.len()`
/// is below the per-event floor (`sizeof(struct inotify_event) + NAME_MAX + 1`, ~273 bytes), and
/// the watcher sizes its buffer well above that.
pub(super) fn read_inotify(inotify_fd: &OwnedFd, buf: &mut [u8]) -> io::Result<usize> {
    match uninterrupted(|| {
        // SAFETY: `buf` is a `&mut [u8]` with valid length; `inotify_fd` is a valid open inotify_fd.
        // The kernel writes whole records into the prefix; the trailing tail is undefined but the
        // caller consumes only the returned `count` bytes.
        let count = unsafe {
            libc::read(inotify_fd.as_raw_fd(), buf.as_mut_ptr().cast::<c_void>(), buf.len())
        };
        // A negative count is the call failing, as `errno` says.
        usize::try_from(count).map_err(|_| Error::last_os_error())
    }) {
        Err(e) if e.raw_os_error() == Some(libc::EAGAIN) => Ok(0),
        answer => answer,
    }
}

/// Open `path` with `O_PATH | O_NOFOLLOW | O_CLOEXEC`, made again where interrupted. The fd binds
/// to a specific inode regardless of subsequent path-level renames; used by the watcher's race-free
/// install.
///
/// `O_PATH` permits `fstat` even without read permission and does not pin the inode against `unlink`
/// — exactly the discipline kqueue's `O_EVTONLY` provides on Darwin. `O_CLOEXEC` covers the `open →
/// fstat → add_watch → drop(fd)` window: the actuator's fork+exec can race against any of those
/// steps, and a leaked `O_PATH` fd in the child would prolong the inode's reference count for the
/// child's lifetime. Plugging the leak at `open()` time is uniform with the watcher's three
/// persistent fds.
pub(super) fn open_o_path(path: &Path) -> io::Result<OwnedFd> {
    let cstr = path_to_cstring(path)?;
    uninterrupted(|| {
        // SAFETY: `cstr` is a valid NUL-terminated C string; `flags` is a valid `O_*` bit set. `open`
        // returns a non-negative fd or -1.
        let raw =
            unsafe { libc::open(cstr.as_ptr(), libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
        if raw < 0 {
            return Err(Error::last_os_error());
        }
        // SAFETY: `raw >= 0` ⇒ `open` handed us a fresh owned fd.
        Ok(unsafe { OwnedFd::from_raw_fd(raw) })
    })
}

#[cfg(test)]
mod tests {
    use super::{PROC_FD_PATH_BUF, format_proc_fd_path, inotify_init, read_inotify};
    use std::os::fd::AsFd;
    use std::time::{Duration, Instant};

    /// `i32::MAX` (= `2_147_483_647`, 10 digits) is the worst-case fd value
    /// [`std::os::fd::OwnedFd::as_raw_fd`] could legitimately return. The buffer must accommodate
    /// prefix (14) + digits (10) + NUL (1) = 25 bytes; this pins the [`PROC_FD_PATH_BUF`] sizing.
    #[test]
    fn format_proc_fd_path_i32_max_fits_buffer() {
        let mut buf = [0u8; PROC_FD_PATH_BUF];
        let cstr = format_proc_fd_path(&mut buf, i32::MAX);
        assert_eq!(cstr.to_bytes(), b"/proc/self/fd/2147483647");
        assert_eq!(cstr.to_bytes_with_nul().len(), 25);
    }

    /// Live syscall: open an inotify instance and an `O_PATH` fd on the temp dir, then verify the
    /// fused helper round-trips against the real kernel. Exercises the full allocation-free path
    /// that the watcher's hot paths now depend on.
    #[test]
    fn inotify_add_watch_fd_round_trip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let inotify_fd = super::inotify_init().expect("inotify_init");
        let target_fd = super::open_o_path(dir.path()).expect("open_o_path");
        let wd = super::inotify_add_watch_fd(&inotify_fd, target_fd.as_fd(), libc::IN_CREATE)
            .expect("inotify_add_watch_fd");
        assert!(wd >= 0, "wd must be non-negative");
        let _ = super::inotify_rm_watch(&inotify_fd, wd);
    }

    /// [`read_inotify`] on an empty queue must return promptly: the `IN_NONBLOCK` flag armed at
    /// [`inotify_init`] makes `read(2)` return `EAGAIN` immediately, which the helper folds into
    /// `Ok(0)`. Pins the non-blocking contract the trait surface ([`crate::FsWatcher::drain_ready`])
    /// relies on for the drain-to-empty loop's termination — a regression that dropped `IN_NONBLOCK`
    /// would deadlock here on a fresh inotify fd.
    #[test]
    fn read_inotify_empty_queue_returns_promptly() {
        let fd = inotify_init().expect("inotify_init");
        let mut buf = [0u8; 1024];
        let start = Instant::now();
        let filled = read_inotify(&fd, &mut buf).expect("read ok");
        let elapsed = start.elapsed();
        assert_eq!(filled, 0, "no events were registered");
        assert!(
            elapsed < Duration::from_millis(100),
            "non-blocking read must return promptly; took {elapsed:?}"
        );
    }
}
