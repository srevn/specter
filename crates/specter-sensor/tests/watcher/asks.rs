//! What an ask answers of its name, whichever kernel is asked: what the name holds, whatever stood
//! there before; and the watch that stands on it kept, whatever an open would be refused for.

use crate::{changed_in, drain_for, told, watcher};
use nix::sys::resource::{Resource, setrlimit};
use specter_core::testkit::key;
use specter_core::{ClassSet, Departure, FsEvent, WatchFailure, WatchOutcome};
use specter_sensor::testkit::ModeGuard;
use specter_sensor::testkit::kernel::make_fifo;
use specter_sensor::{DefaultWatcher, Watcher};
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, symlink};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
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

/// A slot asked again after its object was replaced at its name, as a log is rotated, is placed on
/// the new object and lets the old one go: a write to that under its new name reaches the slot no
/// more, and one to the new object does.
#[test]
fn a_slot_asked_again_after_its_object_was_replaced_is_placed_on_the_new_one() {
    let temp_dir = TempDir::new().unwrap();
    let [log, rotated] = ["app.log", "app.log.1"].map(|name| temp_dir.path().join(name));
    let write = |path: &Path| {
        let mut file = OpenOptions::new().create(true).append(true).open(path).unwrap();
        file.write_all(b"y").unwrap();
    };
    write(&log);
    let mut watcher = watcher();
    let WatchOutcome::Placed(old) = ask(&mut watcher, 1, &log) else {
        panic!("a fresh slot is placed");
    };
    fs::rename(&log, &rotated).unwrap();
    write(&log);
    let again = ask(&mut watcher, 1, &log);
    let is_new = matches!(again, WatchOutcome::Placed(new) if new.fs_id() != old.fs_id());
    assert!(is_new, "placed on the new object: {again:?}");

    write(&rotated);
    assert_eq!(drain_for(&mut watcher, Duration::from_millis(200)), [], "the old one is let go");
    write(&log);
    let told = drain_for(&mut watcher, Duration::from_millis(100));
    assert_eq!(told, [(key(1), FsEvent::Changed(ClassSet::CONTENT))]);
}

/// An ask that places no watch takes none away, whether its name holds nothing or a file the daemon
/// may not read. That the slot's own file left the name is told still, by the event it is; and told
/// so, the file is told of on, for no other watch hears it yet at the name it was renamed to.
#[test]
fn an_ask_that_places_no_watch_takes_none_away() {
    let unreadable = WatchOutcome::Failed(WatchFailure::Unwatchable { errno: libc::EACCES });
    for (replaced, answer) in [(false, WatchOutcome::Vanished), (true, unreadable)] {
        let temp_dir = TempDir::new().unwrap();
        let [file, aside] = ["file", "aside"].map(|name| temp_dir.path().join(name));
        fs::write(&file, "x").unwrap();
        let mut watcher = watcher();
        let placed = ask(&mut watcher, 1, &file);
        assert!(matches!(placed, WatchOutcome::Placed(_)), "{placed:?}");
        fs::rename(&file, &aside).unwrap();
        let _closed = replaced.then(|| {
            fs::write(&file, "another").unwrap();
            ModeGuard::set(&file, 0o000)
        });

        assert_eq!(ask(&mut watcher, 1, &file), answer, "its leaving untold");
        assert_eq!(told(&mut watcher), [(key(1), FsEvent::Gone(Departure::Renamed))]);
        assert_eq!(ask(&mut watcher, 1, &file), answer, "its leaving told");
        OpenOptions::new().append(true).open(&aside).unwrap().write_all(b"y").unwrap();
        assert_eq!(told(&mut watcher), [(key(1), FsEvent::Changed(ClassSet::CONTENT))]);
    }
}

/// With every descriptor the process may hold spent, an ask answers for what its name holds, as ever:
/// nothing, or what no watch is put on; and a watch that stands is kept, a file's and a directory's.
/// A name that wants an open is refused for want of a descriptor, and it alone.
#[test]
fn an_ask_with_no_descriptor_to_spare_answers_for_what_its_name_holds() {
    let temp_dir = TempDir::new().unwrap();
    let at = |name: &str| temp_dir.path().join(name);
    fs::create_dir(at("dir")).unwrap();
    for name in ["file", "new"] {
        fs::write(at(name), "x").unwrap();
    }
    symlink("new", at("link")).unwrap();
    let mut watcher = watcher();
    for (slot, name) in [(1, "dir"), (2, "file")] {
        let placed = ask(&mut watcher, slot, &at(name));
        assert!(matches!(placed, WatchOutcome::Placed(_)), "{name}: {placed:?}");
    }

    setrlimit(Resource::RLIMIT_NOFILE, 64, 64).expect("setrlimit");
    let spent: Vec<File> = std::iter::from_fn(|| File::open("/").ok()).collect();
    let kept = [(1, "dir"), (2, "file")].map(|(slot, name)| ask(&mut watcher, slot, &at(name)));
    let others = ["new", "link", "nothing", "nothing/under"]
        .map(|name| ask(&mut watcher, 3, &temp_dir.path().join(name)));
    drop(spent);

    assert!(kept.iter().all(|kept| matches!(kept, WatchOutcome::Kept(_))), "{kept:?}");
    let spent = WatchOutcome::Failed(WatchFailure::Pressure { errno: libc::EMFILE });
    let link = WatchOutcome::Failed(WatchFailure::Unwatchable { errno: libc::ENOTSUP });
    assert_eq!(others, [spent, link, WatchOutcome::Vanished, WatchOutcome::Vanished]);
}

/// A file and a directory their owner may write and no one read, each asked for again as it was:
/// the watch that stands is kept, and hears on.
#[test]
fn a_watch_that_stands_is_kept_where_the_daemon_may_read_no_more() {
    let temp_dir = TempDir::new().unwrap();
    let [file, dir] = ["file", "dir"].map(|name| temp_dir.path().join(name));
    fs::write(&file, "x").unwrap();
    fs::create_dir(&dir).unwrap();
    let asks = [(key(1), &file, ClassSet::CONTENT), (key(2), &dir, ClassSet::STRUCTURE)];
    let mut watcher = watcher();
    for (slot, path, events) in asks {
        let placed = watcher.watch(slot, &Arc::from(path.as_path()), events);
        assert!(matches!(placed, WatchOutcome::Placed(_)), "{placed:?}");
    }
    let _closed = [ModeGuard::set(&file, 0o200), ModeGuard::set(&dir, 0o300)];
    for (slot, path, events) in asks {
        let kept = watcher.watch(slot, &Arc::from(path.as_path()), events);
        assert!(matches!(kept, WatchOutcome::Kept(_)), "{}: {kept:?}", path.display());
    }

    OpenOptions::new().append(true).open(&file).unwrap().write_all(b"y").unwrap();
    fs::write(dir.join("made"), "").unwrap();
    let told = drain_for(&mut watcher, Duration::from_millis(100));
    for (slot, path, class) in asks {
        let heard = told.iter().any(|&(told, event)| told == slot && changed_in(event, class));
        assert!(heard, "{}: {told:?}", path.display());
    }
}
