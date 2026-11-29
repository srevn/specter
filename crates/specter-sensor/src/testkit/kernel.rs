//! What a test makes the kernel do that `std` has no call for: a FIFO, a mapping read or written,
//! an extended attribute, and a raised open-file limit.

use std::ffi::CString;
use std::fs::{File, OpenOptions};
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

/// Map `path` shared and writable, write its first byte through the mapping, sync the mapping to
/// the file, and let it go: a change to the file's bytes that no `write(2)` makes.
///
/// # Errors
///
/// The open, `mmap(2)`, `msync(2)` or `munmap(2)` failure; an empty file cannot be mapped (`EINVAL`).
#[allow(unsafe_code)]
pub fn write_mapped(path: &Path) -> io::Result<()> {
    let file = OpenOptions::new().read(true).write(true).open(path)?;
    let len = usize::try_from(file.metadata()?.len()).map_err(io::Error::other)?;
    // SAFETY: a fresh shared writable mapping of a descriptor open for reading and writing; nothing
    // else refers to it.
    let at = unsafe {
        libc::mmap(
            ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            file.as_raw_fd(),
            0,
        )
    };
    if at == libc::MAP_FAILED {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `at` starts the live writable mapping just made, which is at least one byte long.
    unsafe { ptr::write_volatile(at.cast::<u8>(), b'm') };
    // SAFETY: `at` and `len` are the live mapping made above.
    let synced = if unsafe { libc::msync(at, len, libc::MS_SYNC) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    };
    // SAFETY: `at` and `len` are the mapping made above, and the write through it has ended.
    let unmapped = if unsafe { libc::munmap(at, len) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    };
    synced.and(unmapped)
}

/// Set an extended attribute of `path`, not following it: a change to the file's attributes alone.
///
/// # Errors
///
/// A `path` holding a NUL byte, or the call's failure: a file system that holds no extended
/// attributes refuses it.
#[allow(unsafe_code)]
pub fn set_xattr(path: &Path) -> io::Result<()> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    let value = b"1";
    // SAFETY (each arm): `path` and the attribute's name are NUL-terminated strings that outlive
    // the call, and `value` is `value.len()` bytes the call only reads.
    #[cfg(target_os = "macos")]
    let failed = unsafe {
        libc::setxattr(
            path.as_ptr(),
            c"user.specter".as_ptr(),
            value.as_ptr().cast(),
            value.len(),
            0,
            libc::XATTR_NOFOLLOW,
        )
    } != 0;
    #[cfg(target_os = "linux")]
    let failed = unsafe {
        libc::lsetxattr(
            path.as_ptr(),
            c"user.specter".as_ptr(),
            value.as_ptr().cast(),
            value.len(),
            0,
        )
    } != 0;
    #[cfg(target_os = "freebsd")]
    let failed = unsafe {
        libc::extattr_set_link(
            path.as_ptr(),
            libc::EXTATTR_NAMESPACE_USER,
            c"specter".as_ptr(),
            value.as_ptr().cast(),
            value.len(),
        )
    } < 0;
    if failed { Err(io::Error::last_os_error()) } else { Ok(()) }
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
