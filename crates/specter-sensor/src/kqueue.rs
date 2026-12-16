//! kqueue-backed `FsWatcher` — macOS / FreeBSD only.

#[cfg(target_pointer_width = "32")]
compile_error!(
    "specter-sensor: 32-bit targets are unsupported — `kqueue::udata` \
     would lose 32 bits of `ResourceId.as_ffi()`."
);

mod ffi;
mod limit;
mod normalize;
mod translate;
mod watcher;

pub(crate) use limit::raise_open_file_limit;
pub use watcher::KqueueWatcher;
