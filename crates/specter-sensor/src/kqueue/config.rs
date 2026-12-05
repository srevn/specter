//! `KqueueConfigWatcher` — kqueue-backed [`ConfigWatcher`] for the daemon's own config file.
//!
//! Single-threaded: one thread owns the watcher value and drives
//! [`drain_ready`](ConfigWatcher::drain_ready). The kqueue fd is exposed via [`AsFd`] so a reactor
//! can register it for edge-triggered readiness; `drain_ready` is non-blocking and drains the kqueue
//! to empty on every call.
//!
//! # Watch shape
//!
//! Two registrations on the same kqueue fd:
//!
//! - **File fd** — the config file, opened by its name in the directory below and registered with
//!   the full file mask (`NOTE_WRITE | NOTE_EXTEND | NOTE_DELETE | NOTE_RENAME | NOTE_LINK |
//!   NOTE_REVOKE | NOTE_ATTRIB`). Catches in-place edits, atomic-rename source side, terminal flags
//!   (delete / move / revoke), and `chmod` / `chown` (`NOTE_ATTRIB`; the driver's lstat filter then
//!   sees the mode / ownership delta). `NOTE_ATTRIB` also fires on `setxattr` / `chflags` / `utimes`
//!   — noisy on macOS where `LaunchServices` writes `com.apple.lastuseddate#PS` on every Finder open
//!   / Quick Look — but the driver's `FileMeta` fingerprints only mode / uid / gid (not ctime), so
//!   those wakes collapse to a no-op at the convergence point. Dropped to `None` on any terminal
//!   flag.
//!
//! - **Parent dir fd** — the directory the file is a name in, opened by its canonical path once and
//!   registered with bare `NOTE_WRITE`. Fires on any dir-contents change (atomic save's rename,
//!   delete, recreate, sibling activity). Held for the watcher's lifetime, and what every open of
//!   the file looks its name up in.
//!
//! The watcher follows the directory it holds. Once that directory is renamed, a file made again in
//! it is still found and heard, while a reload reads the configured path: the two part, and
//! auto-reload is restart-required there, as it is once the directory is removed.
//!
//! Kqueue events carry no name on the parent fd, so the watcher cannot pre-classify "this was about
//! my basename" without an extra syscall. Every parent pulse becomes an `Ok(true)` return; the
//! driver's lstat-vs-`FileMeta` filter at the convergence point suppresses no-op pulses.
//!
//! # Opportunistic re-open
//!
//! The file fd is dropped on terminal flags. The watcher does not own a state machine for "waiting
//! for recreate" — after the drain-to-empty loop completes, [`ConfigWatcher::drain_ready`] checks
//! the *final* `file_fd` state and calls `try_reopen` iff a real event landed and the fd is now
//! `None`. The decision is post-loop-of-loops, so the kqueue-unspecified intra-batch order of the
//! parent's `NOTE_WRITE` and the file's terminal `NOTE_DELETE`/`NOTE_RENAME`/`NOTE_REVOKE` is
//! irrelevant, and so is the kernel splitting one logical burst across two `kevent` drains within a
//! single `drain_ready` invocation: every ordering converges on the same post-loop state.
//! `try_reopen` is idempotent (`is_some()` short-circuit) and `ENOENT`-fast, so a call on a
//! not-yet-recreated file is cheap and the next real event retries.
//!
//! # Drop semantics
//!
//! Default field-order drop:
//! - `file_fd` (`Option<OwnedFd>`) — kernel auto-removes the vnode registration when the fd closes.
//! - `parent_fd` ([`OwnedFd`]) — same.
//! - `name` — a heap drop, no syscall.
//! - `kq` ([`OwnedFd`]) closes, kernel-reaping any queued events.

use crate::ConfigWatcher;
use crate::kqueue::ffi;
use std::ffi::CString;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// `udata` correlation tokens for the two vnode registrations.
///
/// Plain `1` / `2` — eye-catcher patterns would be noise here. The engine watcher encodes a
/// `ResourceId.as_ffi()` into `udata` and lives on a *different* kqueue fd, so a `KeyData` round-trip
/// cannot collide with these constants.
const FILE_UDATA: u64 = 1;
const PARENT_UDATA: u64 = 2;

/// Per-FD vnode mask installed on the file watch.
///
/// Every flag relevant to a config file:
///
/// | Flag         | Why we listen                                        |
/// |--------------|------------------------------------------------------|
/// | `NOTE_WRITE` | content modification (in-place edit)                 |
/// | `NOTE_EXTEND`| append / truncate                                    |
/// | `NOTE_DELETE`| terminal — entry unlinked                            |
/// | `NOTE_RENAME`| terminal — entry renamed                             |
/// | `NOTE_LINK`  | hardlink count change (rare for configs, cheap)      |
/// | `NOTE_REVOKE`| terminal — fd revoked                                |
/// | `NOTE_ATTRIB`| `chmod` / `chown` — closes the recovery gap for      |
/// |              | `EACCES`-after-`chmod`. Also fires on `setxattr` /   |
/// |              | `chflags` / macOS LaunchServices `lastuseddate`      |
/// |              | xattr; the driver's lstat filter (mode + ownership)  |
/// |              | rejects those without a re-parse.                    |
const FILE_FFLAGS: u32 = libc::NOTE_WRITE
    | libc::NOTE_EXTEND
    | libc::NOTE_DELETE
    | libc::NOTE_RENAME
    | libc::NOTE_LINK
    | libc::NOTE_REVOKE
    | libc::NOTE_ATTRIB;

/// Per-FD vnode mask installed on the parent directory.
///
/// Bare `NOTE_WRITE` — fires on any dir-contents change (entry add / remove / rename, including
/// atomic save's rename and delete / recreate). The terminal flags on the parent (`NOTE_DELETE` /
/// `NOTE_RENAME`) are intentionally *not* watched: parent-dir loss is a documented restart-required
/// limitation, and the silent-skip behaviour matches the SIGHUP-only fallback.
const PARENT_FFLAGS: u32 = libc::NOTE_WRITE;

/// Maximum events drained per `kevent` syscall. The config watcher is only deciding "any event vs.
/// wake-only," so the batch size only shapes how many drain syscalls a parent burst takes — 16 fits
/// every realistic editor pattern in one drain while staying small on the stack (`16 *
/// sizeof(libc::kevent) ≈ 512 bytes` on macOS).
const EVENT_BATCH: usize = 16;

/// kqueue-backed [`ConfigWatcher`] for the daemon's config file.
///
/// One file fd + one parent-dir fd registered on a fresh kqueue; see the module docs for the full
/// lifecycle and edge-case matrix. Construct with [`Self::new`]; drive with
/// [`ConfigWatcher::drain_ready`].
#[derive(Debug)]
pub struct KqueueConfigWatcher {
    /// File-side fd. Dropped to `None` on any terminal flag (`NOTE_DELETE` / `NOTE_RENAME` /
    /// `NOTE_REVOKE`); restored by [`Self::try_reopen`] on the next parent event. The kernel
    /// auto-removes the vnode registration when the fd closes, so a drop here is sufficient — no
    /// explicit deregister syscall.
    file_fd: Option<OwnedFd>,
    /// The directory the config file is a name in: watched for its entries, and what
    /// [`Self::open_file`] looks the name up in. If the directory is removed, the fd keeps it but
    /// observes no further events — the documented restart-required path.
    parent_fd: OwnedFd,
    /// The config file's name in its directory.
    name: CString,
    /// The kqueue fd. Exposed through [`AsFd`] so a reactor can register it for edge-triggered
    /// readiness; drop closes the fd and kernel-reaps any queued events.
    kq: OwnedFd,
}

impl KqueueConfigWatcher {
    /// A watcher of the config file `path` names, resolved once: a leaf symlink retargeted later is
    /// restart-required. Every failure is fatal, and the bin then warns and runs on SIGHUP alone:
    /// `path` resolving to nothing (`ENOENT`) or through a cyclic symlink (`ELOOP`), naming no entry
    /// of a directory (`InvalidInput`), or a kqueue call failing. A file gone from its name since
    /// `path` resolved is no failure: the next note on the directory looks for it again.
    pub fn new(path: &Path) -> io::Result<Self> {
        let canonical = path.canonicalize()?;
        let parent = canonical.parent().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "config path has no parent directory")
        })?;
        let name = canonical.file_name().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "config path has no file-name component")
        })?;
        let name = CString::new(name.as_bytes())?;

        let kq = ffi::kqueue_new()?;
        let parent_fd = ffi::open_for_watch(parent)?;
        ffi::register_vnode(&kq, parent_fd.as_fd(), PARENT_UDATA, PARENT_FFLAGS)?;

        // The TOCTOU window here is the price of `Config::from_path_with_meta` running before the
        // watcher: bytes captured atomically with `FileMeta`, then watcher constructed. An edit
        // landing between the two collapses to "file vanished" → leave `file_fd = None`; the bin's
        // post-init `FileMeta::from_path` lstat compares against the captured meta to drive an
        // immediate `reload_signal_tx` pulse if the on-disk state diverged.
        let mut watcher = Self { file_fd: None, parent_fd, name, kq };
        watcher.file_fd = watcher.open_file()?;

        tracing::debug!(
            path = %canonical.display(),
            parent = %parent.display(),
            file_present = watcher.file_fd.is_some(),
            "kqueue config-watcher initialised"
        );
        Ok(watcher)
    }

    /// The config file, opened by its name in the directory the watcher holds and registered; `None`
    /// where no entry has the name.
    fn open_file(&self) -> io::Result<Option<OwnedFd>> {
        let fd = match ffi::open_for_watch_at(self.parent_fd.as_fd(), &self.name) {
            Ok(fd) => fd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        ffi::register_vnode(&self.kq, fd.as_fd(), FILE_UDATA, FILE_FFLAGS)?;
        Ok(Some(fd))
    }

    /// Attempt to open and register the file again, by its name in the directory the watcher holds.
    /// Idempotent: if `file_fd` is already `Some`, no-ops. Any failure is logged at `warn!`; the
    /// next parent event retries.
    fn try_reopen(&mut self) {
        if self.file_fd.is_some() {
            return;
        }
        match self.open_file() {
            Ok(Some(fd)) => {
                tracing::debug!(
                    name = %self.name.to_string_lossy(),
                    "kqueue config-watcher reopened file"
                );
                self.file_fd = Some(fd);
            }
            // Recreate hasn't materialised yet; the next parent NOTE_WRITE event triggers another
            // attempt.
            Ok(None) => {}
            Err(e) => {
                tracing::warn!(
                    ?e,
                    name = %self.name.to_string_lossy(),
                    "kqueue config-watcher reopen failed",
                );
            }
        }
    }
}

impl ConfigWatcher for KqueueConfigWatcher {
    /// Non-blocking drain-to-empty of the kqueue queue. Loops on `ffi::kevent_drain` (zero
    /// `timespec`) until the kernel returns `0`, dispatching each record:
    ///
    /// - **`FILE_UDATA`** — `real_seen = true`. If any terminal flag fires (`NOTE_DELETE` /
    ///   `NOTE_RENAME` / `NOTE_REVOKE`), the file fd is dropped. The kernel auto-removes the vnode
    ///   registration on close.
    /// - **`PARENT_UDATA`** — `real_seen = true`. No inline reopen — see the post-loop recovery
    ///   below.
    /// - **Other udata** — logged at `trace!`. Should not occur given we only register the two known
    ///   idents on this kqueue, but the defensive arm beats a panic on a future kernel surprise.
    ///
    /// After the drain-to-empty loop, `try_reopen` runs iff a real event landed *and* the final
    /// `file_fd` state is `None`. The recovery decision lives outside the loop on purpose: the kernel
    /// may split one logical atomic-save burst across two `kevent` batches (terminal flag in batch
    /// *k*, parent `NOTE_WRITE` in batch *k+1*), and an inside-the-loop `try_reopen` would race the
    /// in-progress inode swap. The post-loop placement makes the decision against the invocation's
    /// final state, independent of both the kqueue-unspecified intra-batch order and the kernel's
    /// across-batch fragmentation.
    ///
    /// `EINTR` is retried inside `ffi::kevent_drain`. Any other `io::Error` propagates verbatim —
    /// the caller logs at `error!` and exits the watcher loop; SIGHUP-only operation continues.
    fn drain_ready(&mut self) -> io::Result<bool> {
        let mut events = [ffi::Kevent::zeroed(); EVENT_BATCH];
        let mut real_seen = false;
        loop {
            let n = ffi::kevent_drain(&self.kq, &mut events)?;
            if n == 0 {
                // Kernel queue drained; edge-triggered contract satisfied.
                break;
            }
            for ev in &events[..n] {
                match ev.udata() {
                    FILE_UDATA => {
                        let f = ev.fflags();
                        if f & (libc::NOTE_DELETE | libc::NOTE_RENAME | libc::NOTE_REVOKE) != 0 {
                            // Drop the fd — kernel removes the vnode reg. The post-loop-of-loops
                            // recovery restores it against the invocation's final state.
                            self.file_fd = None;
                        }
                        real_seen = true;
                    }
                    PARENT_UDATA => {
                        real_seen = true;
                    }
                    other => {
                        tracing::trace!(
                            udata = format_args!("{other:#x}"),
                            "kqueue config-watcher: unexpected udata; dropped"
                        );
                    }
                }
            }
        }

        // Order-independent recovery: decide against the *final* state of `file_fd` after the entire
        // drain-to-empty loop. Parent-knote-before-file-knote, file-knote-before-parent-knote, both,
        // neither, fragmented across kernel batches — every ordering converges here. `try_reopen`
        // is idempotent and `ENOENT`-fast, so a call on a not-yet-recreated file is cheap and the
        // next real event retries.
        if real_seen && self.file_fd.is_none() {
            self.try_reopen();
        }
        Ok(real_seen)
    }
}

impl AsFd for KqueueConfigWatcher {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.kq.as_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ConfigWatcher;
    use mio::unix::SourceFd;
    use mio::{Events, Interest, Poll, Token};
    use std::fs;
    use std::os::fd::{AsFd, AsRawFd};
    use std::os::unix::fs::symlink;
    use std::time::Duration;

    /// How long a test waits for a pulse it caused.
    const PATIENCE: Duration = Duration::from_secs(5);

    /// Whether `w` holds a record, waiting `within` at most.
    fn queued(w: &impl AsFd, within: Duration) -> bool {
        let mut poll = Poll::new().expect("mio Poll");
        let raw = w.as_fd().as_raw_fd();
        poll.registry()
            .register(&mut SourceFd(&raw), Token(0), Interest::READABLE)
            .expect("register the watcher's descriptor");
        let mut ready = Events::with_capacity(1);
        poll.poll(&mut ready, Some(within)).expect("the poll waits");
        !ready.is_empty()
    }

    /// Whether `w` pulses within `within`: its drain's answer once it holds a record, `Ok(false)`
    /// if it holds none by then.
    fn fire_drain<W: ConfigWatcher>(w: &mut W, within: Duration) -> io::Result<bool> {
        if !queued(w, within) {
            return Ok(false);
        }
        w.drain_ready()
    }

    /// Drain `w` until a short window passes with no pulse, so a test's next act starts on an empty
    /// queue.
    fn drain_quiet<W: ConfigWatcher>(w: &mut W) {
        for _ in 0..16 {
            if !matches!(fire_drain(w, Duration::from_millis(20)), Ok(true)) {
                return;
            }
        }
    }

    #[test]
    fn wakes_on_in_place_edit() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = dir.path().join("specter.toml");
        fs::write(&cfg, b"a").expect("write seed");

        let mut w = KqueueConfigWatcher::new(&cfg).expect("watcher init");
        drain_quiet(&mut w);

        fs::write(&cfg, b"b").expect("in-place edit");

        let r = fire_drain(&mut w, PATIENCE).expect("drain ok");
        assert!(r, "in-place edit must wake the watcher (Ok(true))");
    }

    #[test]
    fn wakes_on_atomic_save() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = dir.path().join("specter.toml");
        fs::write(&cfg, b"a").expect("write seed");

        let mut w = KqueueConfigWatcher::new(&cfg).expect("watcher init");
        drain_quiet(&mut w);

        // Write tempfile, then rename — the canonical editor save shape.
        let tmp = dir.path().join("specter.toml.tmp");
        fs::write(&tmp, b"b").expect("write tmp");
        fs::rename(&tmp, &cfg).expect("atomic rename");

        let r = fire_drain(&mut w, PATIENCE).expect("drain ok");
        assert!(r, "atomic save must wake the watcher (Ok(true))");

        // Post-loop recovery against the invocation's final state: a coalesced delete + parent
        // NOTE_WRITE batch restores `file_fd` in this same drain regardless of intra-batch ordering.
        // A kernel-split fragment can leave `file_fd` holding a stale (but `Some`) fd; the end-to-end
        // `atomic_save_then_in_place_edit` test catches that mode.
        assert!(w.file_fd.is_some(), "atomic save must leave a live file fd");
    }

    /// End-to-end check that an atomic save followed by an in-place edit on the recreated file
    /// surfaces a second pulse. Requires the post-loop recovery to install a live file fd on the
    /// new inode against any intra-batch ordering of the file's terminal knote and the parent's
    /// `NOTE_WRITE`; a stranded `file_fd = None` (or a stale fd on the dead inode) would silently
    /// swallow the in-place edit and block the second drain past `PATIENCE`.
    #[test]
    fn atomic_save_then_in_place_edit() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = dir.path().join("specter.toml");
        fs::write(&cfg, b"a").expect("write seed");

        let mut w = KqueueConfigWatcher::new(&cfg).expect("watcher init");
        drain_quiet(&mut w);

        // Atomic save: write staging, rename over. Both knotes (file terminal + parent NOTE_WRITE)
        // fire on this kqueue in kernel-unspecified relative order.
        let tmp = dir.path().join("specter.toml.tmp");
        fs::write(&tmp, b"b").expect("write tmp");
        fs::rename(&tmp, &cfg).expect("atomic rename");

        assert!(
            fire_drain(&mut w, PATIENCE).expect("drain ok"),
            "atomic save must wake the watcher (Ok(true))"
        );
        // Drain any trailing fragments so subsequent state reflects the watcher's settled post-save
        // view.
        drain_quiet(&mut w);
        assert!(w.file_fd.is_some(), "post-loop reopen must restore the file fd on the new inode");

        // In-place edit on the recreated file pulses iff the file fd points at the new inode (rather
        // than the unlinked old one or being null).
        fs::write(&cfg, b"c").expect("in-place edit on recreated file");
        let r = fire_drain(&mut w, PATIENCE).expect("drain ok");
        assert!(r, "in-place edit on recreated file must wake the watcher (Ok(true))");
    }

    #[test]
    fn wakes_on_delete_recreate() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = dir.path().join("specter.toml");
        fs::write(&cfg, b"a").expect("write seed");

        let mut w = KqueueConfigWatcher::new(&cfg).expect("watcher init");
        drain_quiet(&mut w);

        // Phase 1: delete. File NOTE_DELETE drops file_fd; parent NOTE_WRITE pulses. Either or both
        // events satisfy Ok(true).
        fs::remove_file(&cfg).expect("unlink");
        assert!(
            fire_drain(&mut w, PATIENCE).expect("drain ok"),
            "delete must wake the watcher (Ok(true))"
        );
        assert!(w.file_fd.is_none(), "file_fd dropped after terminal flag");

        // Phase 2: recreate. Parent NOTE_WRITE pulses; try_reopen succeeds inside the same
        // drain_ready().
        fs::write(&cfg, b"c").expect("recreate");
        assert!(
            fire_drain(&mut w, PATIENCE).expect("drain ok"),
            "recreate must wake the watcher (Ok(true))"
        );
        assert!(w.file_fd.is_some(), "file_fd reattached by try_reopen on parent event");

        // Phase 3: post-reopen edit pulses through the new file fd — proves the re-register actually
        // rebound the vnode filter.
        drain_quiet(&mut w);
        fs::write(&cfg, b"d").expect("post-recreate edit");
        assert!(
            fire_drain(&mut w, PATIENCE).expect("drain ok"),
            "post-reopen edit must wake the watcher (Ok(true))"
        );
    }

    /// Once its directory is renamed, the watcher looks the file's name up in the directory it holds:
    /// a file made again there is found, and its edit pulses.
    #[test]
    fn wakes_on_delete_recreate_in_a_renamed_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        let etc = dir.path().join("etc");
        fs::create_dir(&etc).expect("mkdir");
        fs::write(etc.join("specter.toml"), b"a").expect("write seed");

        let mut w = KqueueConfigWatcher::new(&etc.join("specter.toml")).expect("watcher init");
        drain_quiet(&mut w);

        let moved = dir.path().join("etc.old");
        fs::rename(&etc, &moved).expect("rename the directory");
        let cfg = moved.join("specter.toml");
        fs::remove_file(&cfg).expect("unlink");
        assert!(fire_drain(&mut w, PATIENCE).expect("drain ok"), "delete must wake the watcher");
        drain_quiet(&mut w);

        fs::write(&cfg, b"b").expect("recreate in the renamed directory");
        assert!(fire_drain(&mut w, PATIENCE).expect("drain ok"), "recreate must wake the watcher");
        drain_quiet(&mut w);

        fs::write(&cfg, b"c").expect("edit the file made again");
        assert!(
            fire_drain(&mut w, PATIENCE).expect("drain ok"),
            "an edit of the file made again in the renamed directory must wake the watcher"
        );
    }

    #[test]
    fn drops_on_init_when_path_resolves_to_symlink_loop() {
        let dir = tempfile::tempdir().expect("tempdir");
        let a = dir.path().join("a");
        let b = dir.path().join("b");
        // Two-link cycle: a → b, b → a. Either side canonicalised resolves through enough hops to
        // trip ELOOP on macOS / FreeBSD.
        symlink(&b, &a).expect("symlink a→b");
        symlink(&a, &b).expect("symlink b→a");

        let r = KqueueConfigWatcher::new(&a);
        let err = r.expect_err("symlink loop must fail watcher init");
        assert_eq!(
            err.raw_os_error(),
            Some(libc::ELOOP),
            "errno passes through unchanged from canonicalize"
        );
    }
}
