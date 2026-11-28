//! What a test makes the kernel do that `std` has no call for: a FIFO, a mapping, and a raised
//! open-file limit.

use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::ptr;

/// Make a FIFO at `path`, readable and writable by its owner.
///
/// # Errors
///
/// A `path` holding a NUL byte, or the `mkfifo(2)` failure.
#[allow(unsafe_code)]
pub fn make_fifo(path: &Path) -> io::Result<()> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: `path` is a NUL-terminated string that outlives the call.
    if unsafe { libc::mkfifo(path.as_ptr(), 0o600) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Map `path` read-only and shared, read its first byte through the mapping, and let the mapping
/// go: the note a mapping raises, with nothing of the file moved but its access time.
///
/// # Errors
///
/// The open, `mmap(2)` or `munmap(2)` failure; an empty file cannot be mapped (`EINVAL`).
#[allow(unsafe_code)]
pub fn map(path: &Path) -> io::Result<()> {
    let file = File::open(path)?;
    let len = usize::try_from(file.metadata()?.len()).map_err(io::Error::other)?;
    // SAFETY: a fresh shared read-only mapping of an open descriptor; nothing else refers to it.
    let at = unsafe {
        libc::mmap(ptr::null_mut(), len, libc::PROT_READ, libc::MAP_SHARED, file.as_raw_fd(), 0)
    };
    if at == libc::MAP_FAILED {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `at` starts the live mapping just made, which is at least one byte long: `mmap` refuses
    // a zero length.
    let _ = unsafe { ptr::read_volatile(at.cast::<u8>()) };
    // SAFETY: `at` and `len` are the mapping made above, and the read through it has ended.
    if unsafe { libc::munmap(at, len) } == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

/// Darwin's `OPEN_MAX` (`<sys/syslimits.h>`), which libc does not carry: with an unlimited hard
/// limit, `setrlimit(2)` refuses a soft one above it.
#[cfg(target_os = "macos")]
const OPEN_MAX: libc::rlim_t = 10240;

/// Raise the process's soft open-file limit to its hard one — on macOS no further than `OPEN_MAX`.
///
/// # Errors
///
/// The `getrlimit(2)` or `setrlimit(2)` failure.
#[allow(unsafe_code)]
pub fn raise_open_file_limit() -> io::Result<()> {
    let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: `limit` is a live `rlimit` the call writes.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) } != 0 {
        return Err(io::Error::last_os_error());
    }
    #[cfg(target_os = "macos")]
    let wanted = limit.rlim_max.min(OPEN_MAX);
    #[cfg(not(target_os = "macos"))]
    let wanted = limit.rlim_max;
    if wanted <= limit.rlim_cur {
        return Ok(());
    }
    let raised = libc::rlimit { rlim_cur: wanted, ..limit };
    // SAFETY: `raised` is a live `rlimit` the call reads.
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const raised) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
