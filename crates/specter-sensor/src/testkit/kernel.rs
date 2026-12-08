//! What a test makes the kernel do that `std` has no call for: a FIFO, a mapping read or written,
//! and an extended attribute.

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
#[expect(unsafe_code, reason = "std's mkfifo is unstable, and the sensor may not take nix")]
pub fn make_fifo(path: &Path) -> io::Result<()> {
    let cstr = CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: `cstr` is a NUL-terminated string that outlives the call.
    if unsafe { libc::mkfifo(cstr.as_ptr(), 0o600) } == 0 {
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
#[expect(unsafe_code, reason = "a mapping is memory another process may change")]
pub fn map_read(path: &Path) -> io::Result<()> {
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
#[expect(unsafe_code, reason = "a mapping is memory another process may change")]
pub fn map_write(path: &Path) -> io::Result<()> {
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
#[expect(unsafe_code, reason = "neither std nor nix sets an extended attribute")]
pub fn set_xattr(path: &Path) -> io::Result<()> {
    let cstr = CString::new(path.as_os_str().as_bytes())?;
    let value = b"1";
    // SAFETY (each arm): `cstr` and the attribute's name are NUL-terminated strings that outlive
    // the call, and `value` is `value.len()` bytes the call only reads.
    #[cfg(target_os = "macos")]
    let failed = unsafe {
        libc::setxattr(
            cstr.as_ptr(),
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
            cstr.as_ptr(),
            c"user.specter".as_ptr(),
            value.as_ptr().cast(),
            value.len(),
            0,
        )
    } != 0;
    #[cfg(target_os = "freebsd")]
    let failed = unsafe {
        libc::extattr_set_link(
            cstr.as_ptr(),
            libc::EXTATTR_NAMESPACE_USER,
            c"specter".as_ptr(),
            value.as_ptr().cast(),
            value.len(),
        )
    } < 0;
    if failed { Err(io::Error::last_os_error()) } else { Ok(()) }
}
