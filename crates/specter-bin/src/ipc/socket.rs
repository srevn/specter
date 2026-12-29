//! The daemon's socket ([`Socket`]): bound at the one path its start is given ([`SocketCandidate`]),
//! its clients taken off it, and its file unlinked with it.

use std::fmt;
use std::fs::{self, Permissions};
use std::io::{self, ErrorKind};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

/// The socket's mode: its owner's alone, whatever directory it is in.
const SOCKET_MODE: u32 = 0o600;

/// A path the socket may be at ([`super::resolve`]), and what a refusal says of it.
#[derive(Debug)]
pub(crate) struct SocketCandidate {
    pub(crate) path: PathBuf,
    /// Where the path came from.
    pub(crate) source: &'static str,
    /// What an operator does where its parent directory is not there.
    pub(crate) hint: &'static str,
}

/// As a refusal names it: `/run/specter/specter.sock (system runtime)`.
impl fmt::Display for SocketCandidate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.path.display(), self.source)
    }
}

/// The socket the daemon's clients connect to, for as long as it serves them: its file goes as it
/// drops, on the daemon's way out and as a panic unwinds.
#[derive(Debug)]
pub(crate) struct Socket {
    listener: UnixListener,
    path: PathBuf,
}

impl Socket {
    /// The socket at the candidate's path, in place of what stands there, unless somebody answers
    /// at it; or why there is none, in a sentence.
    ///
    /// A daemon that hangs keeps its place while its listener's queue has room: the kernel answers
    /// a connect for it, and a client that has gone since stays in the queue. Once that is full macOS
    /// and FreeBSD refuse the connect, and the place is taken; Linux has it wait, and the start with
    /// it.
    ///
    /// Two started at once on one path are not told apart: each finds nobody there, the last to
    /// rename has the path, and the other unlinks that one's file as it ends.
    pub(crate) fn bind(candidate: SocketCandidate) -> Result<Self, String> {
        // All there is to ask of what stands there: the rename takes the place of a dead daemon's
        // socket, of a file and of a link to nothing, and is refused a directory's.
        if UnixStream::connect(&candidate.path).is_ok() {
            return Err(format!("another specter daemon answers at {candidate}"));
        }
        let staging = staging_path(&candidate.path);
        let listener = bind_listener(&staging, &candidate.path).map_err(|error| {
            // The staging name's, which is not the path's where that ends in a slash.
            let parent = staging.parent().unwrap_or(&staging).display();
            let hint = candidate.hint;
            let why = match error.kind() {
                // Of a name that is new there, either is its parent's.
                ErrorKind::NotFound => format!("its parent {parent} does not exist; {hint}"),
                ErrorKind::NotADirectory => {
                    format!("its parent {parent} is not a directory; {hint}")
                }
                _ => error.to_string(),
            };
            format!("cannot bind IPC socket at {candidate}: {why}")
        })?;
        Ok(Self { listener, path: candidate.path })
    }

    /// Where it is bound, as `status` says it.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// The next client that waits, where one does. Its reads and writes wait for nobody, as this
    /// does: Linux and FreeBSD hand over a stream that blocks, whatever its listener is.
    ///
    /// # Errors
    ///
    /// One that stands, the client left waiting: no descriptor free, `ENOMEM`, `ENOBUFS`. macOS alone
    /// closes the client it had no descriptor for (xnu `bsd/kern/uipc_syscalls.c` `accept_nocancel`).
    pub(crate) fn accept(&self) -> io::Result<Option<UnixStream>> {
        match self.listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(true)?;
                Ok(Some(stream))
            }
            Err(error) => match error.kind() {
                // Nobody waits, or who did has gone.
                ErrorKind::WouldBlock | ErrorKind::ConnectionAborted => Ok(None),
                _ => Err(error),
            },
        }
    }
}

impl AsFd for Socket {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.listener.as_fd()
    }
}

impl Drop for Socket {
    /// Unlinks the file, and only then does the listener close. The other way about, a daemon started
    /// in between would find a dead socket, take its place, and have its own file unlinked here.
    fn drop(&mut self) {
        if let Err(error) = fs::remove_file(&self.path)
            && error.kind() != ErrorKind::NotFound
        {
            tracing::warn!(path = %self.path.display(), %error, "ipc socket unlink failed");
        }
    }
}

/// A listener whose accepts wait for nobody, bound at `staging`, given its mode there, and renamed
/// over `path`: nobody finds the path before the mode is set. An error leaves no file at `staging`.
fn bind_listener(staging: &Path, path: &Path) -> io::Result<UnixListener> {
    // What a start of this pid's left that died before its rename.
    let _ = fs::remove_file(staging);
    let listener = UnixListener::bind(staging)?;
    listener
        .set_nonblocking(true)
        .and_then(|()| fs::set_permissions(staging, Permissions::from_mode(SOCKET_MODE)))
        .and_then(|()| fs::rename(staging, path))
        .inspect_err(|_| {
            let _ = fs::remove_file(staging);
        })?;
    Ok(listener)
}

/// What a staging path adds to the socket's, before the pid.
const STAGING_PREFIX: &str = ".tmp.";

/// The most bytes a staging path adds to the socket's: a pid is ten digits at most.
const STAGING_SUFFIX_MAX: usize = STAGING_PREFIX.len() + 10;

/// The bytes of `sockaddr_un`'s `sun_path`, its NUL's among them. std holds a path to them, and hands
/// their number out nowhere.
const SUN_MAX: usize = if cfg!(target_os = "linux") { 108 } else { 104 };

/// The longest path the socket can be bound at: its staging path is the longest name the kernel is
/// handed.
pub(crate) const MAX_SOCKET_PATH_LEN: usize = SUN_MAX - 1 - STAGING_SUFFIX_MAX;

/// Where the socket of `path` is bound before it is renamed: by the whole of `path`, for `lsof` goes
/// on showing the name a socket was bound by, and the pid, which two daemons do not share.
fn staging_path(path: &Path) -> PathBuf {
    let mut staging = path.as_os_str().to_owned();
    staging.push(format!("{STAGING_PREFIX}{}", std::process::id()));
    staging.into()
}

#[cfg(test)]
mod tests {
    use super::{MAX_SOCKET_PATH_LEN, SOCKET_MODE, STAGING_SUFFIX_MAX, Socket, staging_path};
    use crate::ipc::resolve;
    use std::ffi::OsString;
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
    use std::path::Path;

    /// The socket a daemon started with `--socket <path>` binds.
    fn bind(path: &Path) -> Result<Socket, String> {
        Socket::bind(resolve::resolve(Some(path))?.into_first())
    }

    /// The names in `dir`.
    fn names(dir: &Path) -> Vec<OsString> {
        let entries = fs::read_dir(dir).expect("read the directory");
        entries.map(|entry| entry.expect("an entry").file_name()).collect()
    }

    /// A bound socket is its owner's alone and answers, whatever a daemon that is gone left there;
    /// it is the one file its bind leaves, and goes with it.
    #[test]
    fn a_bound_socket_is_its_owners_alone_and_goes_with_it() {
        let a_file = |path: &Path| fs::write(path, "").expect("a file");
        let a_dead_socket = |path: &Path| drop(UnixListener::bind(path).expect("a socket"));
        let a_link_to_nothing = |path: &Path| symlink("nowhere", path).expect("a link");
        // By this very pid, as in a container each start has it.
        let a_staging_file = |path: &Path| fs::write(staging_path(path), "").expect("a file");
        for (left, leave) in [
            ("nothing", (|_| {}) as fn(&Path)),
            ("a file", a_file),
            ("a dead socket", a_dead_socket),
            ("a link to nothing", a_link_to_nothing),
            ("the staging file of a start that died", a_staging_file),
        ] {
            let temp_dir = tempfile::TempDir::new().unwrap();
            let path = temp_dir.path().join("specter.sock");
            leave(&path);

            let socket = bind(&path).unwrap_or_else(|refusal| panic!("over {left}: {refusal}"));

            assert_eq!(names(temp_dir.path()), ["specter.sock"], "over {left}");
            let mode = fs::symlink_metadata(&path).expect("the socket").permissions().mode();
            assert_eq!(mode & 0o777, SOCKET_MODE, "over {left}");
            assert!(UnixStream::connect(&path).is_ok(), "over {left}");
            drop(socket);
            assert!(names(temp_dir.path()).is_empty(), "over {left}");
        }
    }

    /// A bind that is refused says where it was asked for, by whom, and what is wrong there, a
    /// parent's trouble with what to do about it; and leaves what stands there, and no file of its
    /// own.
    #[test]
    fn a_bind_that_is_refused_says_where_and_why() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let at = |name: &str| temp_dir.path().join(name);
        let _daemon = UnixListener::bind(at("live")).expect("a socket");
        symlink("live", at("link")).expect("a link");
        fs::write(at("file"), "").expect("a file");
        fs::create_dir(at("dir")).expect("a directory");
        let stood = names(temp_dir.path());
        for (name, refusal) in [
            ("live", "another specter daemon answers at R/live (from --socket)"),
            ("link", "another specter daemon answers at R/link (from --socket)"),
            (
                "none/s.sock",
                "cannot bind IPC socket at R/none/s.sock (from --socket): its parent R/none does \
                 not exist; create the parent directory",
            ),
            (
                "file/s.sock",
                "cannot bind IPC socket at R/file/s.sock (from --socket): its parent R/file is \
                 not a directory; create the parent directory",
            ),
            (
                "s.sock/",
                "cannot bind IPC socket at R/s.sock/ (from --socket): its parent R/s.sock does \
                 not exist; create the parent directory",
            ),
            (
                "dir",
                "cannot bind IPC socket at R/dir (from --socket): Is a directory (os error 21)",
            ),
        ] {
            let refused = bind(&at(name)).expect_err(name);
            assert_eq!(refused.replace(&at("").display().to_string(), "R/"), refusal);
            assert_eq!(names(temp_dir.path()), stood, "{name}");
        }
        assert!(UnixStream::connect(at("live")).is_ok(), "the daemon it met keeps its place");
    }

    /// A staging path is the socket's, whole, and a suffix. The longest path leaves room for the
    /// longest suffix, and for no byte more: std refuses a name that the platform's `sun_path` does
    /// not hold.
    #[test]
    fn a_staging_path_is_the_sockets_and_a_suffix_there_is_room_for() {
        let path = Path::new("/run/specter/specter.sock");
        let staging = staging_path(path);
        let suffix = staging.to_str().and_then(|staging| staging.strip_prefix(path.to_str()?));
        assert!(suffix.is_some_and(|suffix| suffix.len() <= STAGING_SUFFIX_MAX), "{staging:?}");

        let longest = MAX_SOCKET_PATH_LEN + STAGING_SUFFIX_MAX;
        let is_held = |len| SocketAddr::from_pathname("x".repeat(len)).is_ok();
        assert_eq!([longest, longest + 1].map(is_held), [true, false]);
    }
}
