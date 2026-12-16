//! inotify-backed `FsWatcher` — Linux only.
//!
//! 32-bit Linux is gated out at compile time. The inotify watcher itself does not require
//! pointer-width parity — `wd → ResourceId` routing pays a `BTreeMap` cell rather than stuffing the
//! id into a kernel-supplied slot. The gate exists to keep the rule uniform with the kqueue sibling
//! (which packs `ResourceId` into `kevent.udata`, a `*mut c_void`) so the test fixtures stay
//! 64-bit-only across both backends.

#[cfg(target_pointer_width = "32")]
compile_error!(
    "specter-sensor: 32-bit Linux is unsupported — kept uniform \
     with the kqueue branch; see the module docs."
);

mod ffi;
mod normalize;
mod record;
mod translate;
mod watcher;
mod watches;

pub use watcher::InotifyWatcher;
