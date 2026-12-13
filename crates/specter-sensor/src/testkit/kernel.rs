//! What a test asks of the kernel that `std` has no call for.

use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io;
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
use std::mem::MaybeUninit;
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
/// go: nothing of the file moved but its access time, which macOS raises the attribute note for.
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

/// Map `path` shared and writable, and write its first byte through the mapping: a change to the
/// file's bytes that no `write(2)` makes.
///
/// The mapping is synced to the file and let go, and the file synced: its stamps have moved on every
/// volume once this returns.
///
/// # Errors
///
/// The open, `mmap(2)`, `msync(2)`, `munmap(2)` or `fsync(2)` failure; an empty file cannot be mapped
/// (`EINVAL`).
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
    synced.and(unmapped)?;
    // tmpfs on FreeBSD moves the file's stamps at its sync, or when the syncer passes a second or
    // two later (`sys/fs/tmpfs/tmpfs_vnops.c tmpfs_fsync`); every other volume has moved them by now.
    file.sync_all()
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

/// The file system of the volume `path` is on, by the name `statfs(2)` gives it: `apfs`, `zfs`,
/// `tmpfs`, `ufs`.
///
/// # Errors
///
/// A `path` holding a NUL byte, or the `statfs(2)` failure.
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
#[expect(unsafe_code, reason = "std has no statfs, and the sensor may not take nix")]
pub fn file_system(path: &Path) -> io::Result<String> {
    let cstr = CString::new(path.as_os_str().as_bytes())?;
    let mut volume = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `cstr` is a NUL-terminated string that outlives the call, and `volume` is a `statfs`
    // the call writes.
    if unsafe { libc::statfs(cstr.as_ptr(), volume.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call succeeded, so it wrote `volume` whole.
    let name = unsafe { volume.assume_init() }.f_fstypename;
    Ok(name.iter().map(|c| char::from(c.to_ne_bytes()[0])).take_while(|&c| c != '\0').collect())
}
