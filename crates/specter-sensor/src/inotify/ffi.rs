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
//! `Ok(0)` on `EAGAIN` (empty queue) and never wedges the calling thread; callers block at the
//! reactor level on [`std::os::fd::AsFd::as_fd`] of the watcher, never inside the FFI.

#![expect(unsafe_code, reason = "the inotify backend makes its syscalls here, behind safe fns")]

use crate::uninterrupted;
use libc::{self, IN_CLOEXEC, IN_MASK_ADD, IN_NONBLOCK, c_int, c_void};
use std::ffi::CStr;
use std::io::{self, Error, Write};
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};

/// Create an inotify instance with `IN_NONBLOCK | IN_CLOEXEC`.
///
/// `IN_NONBLOCK` has a read of an empty queue answer `EAGAIN` instead of blocking the calling thread;
/// `IN_CLOEXEC` plugs the fork+exec leak (see module docs).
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

/// Have the kernel hear `mask` of the inode `fd` is on, beside whatever it hears of it already, and
/// hand back the inode's watch descriptor: a fresh one where it has no watch, or the one it has,
/// whatever name that was reached by.
///
/// `IN_MASK_ADD`, for a mask is never replaced. Another slot may hear by the same descriptor; and
/// the kernel replaces a mask by writing none and then the new one, which its event path reads with
/// no lock (`fs/notify/inotify/inotify_user.c inotify_update_existing_watch`, `fs/notify/fsnotify.c
/// send_to_group`), so what is done in between raises nothing, and nothing says so.
///
/// The add is made on `/proc/self/fd/N`, a magic symlink the kernel resolves to the very inode `fd`
/// is on, whatever its name came to hold since the open.
///
/// The call is made again where interrupted. The realistic error set is `EACCES` (the daemon may
/// not read the inode, which the kernel asks at every add), `ENOSPC`
/// (`/proc/sys/fs/inotify/max_user_watches` exceeded), `ENOMEM`; and `ENOENT` where `/proc` is not
/// mounted, which says nothing of the watched name.
pub(super) fn inotify_add_watch_fd(
    inotify_fd: &OwnedFd, fd: BorrowedFd<'_>, mask: u32,
) -> io::Result<c_int> {
    let mut buf = [0u8; PROC_FD_PATH_BUF];
    let cstr = format_proc_fd_path(&mut buf, fd.as_raw_fd());
    let mask = mask | IN_MASK_ADD;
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
/// The kernel queues the watch's `IN_IGNORED` and frees its descriptor, which can come back once
/// the counter that hands descriptors out wraps (`fs/notify/inotify/inotify_user.c
/// inotify_ignored_and_remove_idr`, `inotify_add_to_idr`): a record of the watch that went, unread
/// still, then reads as the next one's.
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

/// How many bytes the records queued now come to, as a read takes them: the kernel adds them up under
/// the queue's lock (`fs/notify/inotify/inotify_user.c inotify_ioctl`).
pub(super) fn queued_bytes(inotify_fd: &OwnedFd) -> io::Result<usize> {
    let mut queued: c_int = 0;
    // SAFETY: `inotify_fd` is a valid open inotify_fd, and `FIONREAD` writes the one `c_int` it is
    // handed, which outlives the call.
    let answered = unsafe { libc::ioctl(inotify_fd.as_raw_fd(), libc::FIONREAD, &raw mut queued) };
    if answered < 0 {
        return Err(Error::last_os_error());
    }
    // A sum past what a `c_int` holds wraps below zero.
    Ok(usize::try_from(queued).unwrap_or(usize::MAX))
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

    /// Live syscall: open an inotify instance and the temp dir, then verify the fused helper
    /// round-trips against the real kernel.
    #[test]
    fn inotify_add_watch_fd_round_trip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let inotify_fd = super::inotify_init().expect("inotify_init");
        let target_fd = std::fs::File::open(dir.path()).expect("open the directory");
        let wd = super::inotify_add_watch_fd(&inotify_fd, target_fd.as_fd(), libc::IN_CREATE)
            .expect("inotify_add_watch_fd");
        assert!(wd >= 0, "wd must be non-negative");
        let _ = super::inotify_rm_watch(&inotify_fd, wd);
    }

    /// [`read_inotify`] on an empty queue must return promptly: the `IN_NONBLOCK` flag armed at
    /// [`inotify_init`] makes `read(2)` return `EAGAIN` immediately, which the helper folds into
    /// `Ok(0)`: a regression that dropped `IN_NONBLOCK` would deadlock here on a fresh inotify fd.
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
