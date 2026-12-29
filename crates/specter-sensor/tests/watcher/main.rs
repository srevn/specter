//! The watchers end to end, on a real file system: real files and directories are watched, and what
//! the kernel tells the watcher is read. What both backends promise is asked of the platform's own
//! ([`watcher`]); a backend's module asks what its kernel alone does.

mod asks;
mod departures;
mod names;
mod wait;

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
mod kqueue {
    mod basic;
    mod departures;
    mod edit;
    mod emfile;
    mod notes;
    mod rewatch;
    mod save;
    mod wake;
}

#[cfg(target_os = "linux")]
mod inotify {
    mod basic;
    mod cloexec;
    mod departures;
    mod edit;
    mod enospc;
    mod ignored;
    mod kept;
    mod notes;
    mod overflow;
    mod reuse;
    mod rewatch;
    mod save;
    mod swap;
    mod wake;
}

use mio::unix::SourceFd;
use mio::{Events, Interest, Poll, Token};
use specter_core::{ClassSet, FsEvent, ResourceId};
use specter_sensor::{DefaultWatcher, FsWatcher, WatcherEvent, default_watcher};
use std::os::fd::{AsFd, AsRawFd};
use std::time::{Duration, Instant};

/// How long a test waits for a change it caused: the kernel queues a record within the call that
/// raises it, so only a loaded host comes near this.
const PATIENCE: Duration = Duration::from_secs(2);

/// The longest a drain waits on the watcher's descriptor before it drains again.
const SLICE: Duration = Duration::from_millis(50);

/// What a drain hands back: each change the watcher told, and the slot it told it of, in order.
type Changes = Vec<(ResourceId, FsEvent)>;

/// The platform's watcher, its slots kept to no share but what the process may hold.
fn watcher() -> DefaultWatcher {
    default_watcher(0).expect("a watcher").0
}

/// The changes `watcher` drains until one answers `wanted`, within [`PATIENCE`]: `Ok` once one does,
/// `Err` holding every change drained if none does.
fn drain_until(
    watcher: &mut impl FsWatcher, wanted: impl Fn(&(ResourceId, FsEvent)) -> bool,
) -> Result<Changes, Changes> {
    drain(watcher, PATIENCE, |changes| changes.iter().any(&wanted))
}

/// Every change `watcher` drains within `window`.
fn drain_for(watcher: &mut impl FsWatcher, window: Duration) -> Changes {
    let (Ok(changes) | Err(changes)) = drain(watcher, window, |_| false);
    changes
}

/// What `watcher` tells from here on, by slot: each kernel queues the notes of one change in an order
/// of its own.
fn told(watcher: &mut impl FsWatcher) -> Changes {
    let mut told = drain_for(watcher, Duration::from_millis(100));
    told.sort_by_key(|&(slot, _)| slot);
    told
}

/// The changes `watcher` drains within `within`, ending early once `done` holds of them all: `Ok`
/// once it does, `Err` if it never did, each holding every change drained. It drains at once, so
/// what the watcher owes is read before any record wakes its descriptor, then again at each wake or
/// each [`SLICE`], until `within` passes. A failed drain, or an overflow, which no test here
/// provokes, fails the test: either would leave a test reading changes that were lost.
fn drain(
    watcher: &mut impl FsWatcher, within: Duration, done: impl Fn(&[(ResourceId, FsEvent)]) -> bool,
) -> Result<Changes, Changes> {
    let deadline = Instant::now() + within;
    let mut poll = poll_for(watcher);
    let mut ready = Events::with_capacity(1);
    let mut changes = Vec::new();
    loop {
        let mut drained = Vec::new();
        watcher.drain_ready(&mut drained).expect("the watcher drains");
        changes.extend(drained.into_iter().map(|event| match event {
            WatcherEvent::Fs { resource, event } => (resource, event),
            WatcherEvent::Overflow => panic!("the watcher overflowed"),
        }));
        if done(&changes) {
            return Ok(changes);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(changes);
        }
        poll.poll(&mut ready, Some(left.min(SLICE))).expect("the poll waits");
    }
}

/// Whether `watcher` holds a record, waiting `within` at most.
fn queued(watcher: &impl AsFd, within: Duration) -> bool {
    let mut ready = Events::with_capacity(1);
    poll_for(watcher).poll(&mut ready, Some(within)).expect("the poll waits");
    !ready.is_empty()
}

/// A poll registered on `watcher`'s descriptor, readable while it holds a record.
fn poll_for(watcher: &impl AsFd) -> Poll {
    let poll = Poll::new().expect("mio Poll");
    let raw = watcher.as_fd().as_raw_fd();
    poll.registry()
        .register(&mut SourceFd(&raw), Token(0), Interest::READABLE)
        .expect("register the watcher's descriptor");
    poll
}

/// Whether `event` is a change in `class`. A real watcher's set holds whatever else the slot's
/// classes caught with it, so a test asks for the class it provoked, not the whole set.
const fn changed_in(event: FsEvent, class: ClassSet) -> bool {
    matches!(event, FsEvent::Changed(classes) if classes.contains(class))
}
