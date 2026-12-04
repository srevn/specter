//! The watchers end to end, on a real file system: each backend's module watches real files and
//! directories and reads what the kernel tells its watcher.

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
mod kqueue;

#[cfg(target_os = "linux")]
mod inotify;
