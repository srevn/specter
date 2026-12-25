//! What an ask answers of its name: what the name holds, whichever kernel is asked and whatever stood
//! there before.

use crate::watcher;
use specter_core::testkit::key;
use specter_core::{ClassSet, WatchFailure, WatchOutcome};
use specter_sensor::testkit::kernel::make_fifo;
use specter_sensor::{DefaultWatcher, Watcher};
use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, symlink};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::sync::Arc;
use tempfile::TempDir;

fn ask(watcher: &mut DefaultWatcher, slot: u64, path: &Path) -> WatchOutcome {
    watcher.watch(key(slot), &Arc::from(path), ClassSet::CONTENT)
}

/// A name nothing is at is found so, by the absence every read draws: no entry, a file on the way,
/// or a link there that loops; and at a slot that held a watch at that name as at one that did not.
#[test]
fn a_name_that_holds_nothing_is_found_so() {
    let temp_dir = TempDir::new().unwrap();
    let dir = temp_dir.path().join("dir");
    let file = dir.join("file");
    fs::create_dir(&dir).unwrap();
    fs::write(&file, "x").unwrap();
    let mut watcher = watcher();
    let placed = ask(&mut watcher, 1, &file);
    assert!(matches!(placed, WatchOutcome::Placed(_)), "{placed:?}");
    assert_eq!(ask(&mut watcher, 2, &dir.join("missing")), WatchOutcome::Vanished);
    assert_eq!(ask(&mut watcher, 2, &file.join("under")), WatchOutcome::Vanished);

    fs::rename(&dir, temp_dir.path().join("away")).unwrap();
    symlink(&dir, &dir).unwrap();
    assert_eq!(ask(&mut watcher, 1, &file), WatchOutcome::Vanished, "through a loop, asked again");
    assert_eq!(ask(&mut watcher, 2, &file), WatchOutcome::Vanished, "through a loop");
}

/// A symlink, a socket and a FIFO are refused for what they are, the FIFO left with no reader; and
/// a path no kernel takes is refused as any the path refuses is, by no `errno` of the kernel's.
#[test]
fn a_name_that_holds_what_no_watch_is_put_on_is_refused() {
    let temp_dir = TempDir::new().unwrap();
    let [link, socket, fifo] = ["link", "socket", "fifo"].map(|name| temp_dir.path().join(name));
    symlink(temp_dir.path(), &link).unwrap();
    let _listener = UnixListener::bind(&socket).unwrap();
    make_fifo(&fifo).unwrap();
    let nul = Path::new(OsStr::from_bytes(b"/tmp/has\0nul"));

    let mut watcher = watcher();
    let refused = |errno| WatchOutcome::Failed(WatchFailure::Unwatchable { errno });
    for path in [&link, &socket, &fifo] {
        assert_eq!(ask(&mut watcher, 1, path), refused(libc::ENOTSUP), "{}", path.display());
    }
    assert_eq!(ask(&mut watcher, 1, nul), refused(libc::EIO));
    let writer = OpenOptions::new().write(true).custom_flags(libc::O_NONBLOCK).open(&fifo);
    assert_eq!(writer.err().and_then(|e| e.raw_os_error()), Some(libc::ENXIO), "a reader");
}
