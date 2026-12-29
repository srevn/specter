//! Where the daemon's socket is ([`resolve`]): one policy, which the daemon binds by and a client
//! dials by, so a client needs no flag to reach a daemon started with none.

use super::socket::{MAX_SOCKET_PATH_LEN, SocketCandidate};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// The paths there are, which a client tries in turn: it sees neither the daemon's arguments nor
/// its environment.
#[derive(Debug)]
pub(crate) enum Resolution {
    /// The one an operator named, tried alone: where nobody answers it is theirs to mend, and no
    /// client is taken to another daemon in silence.
    Pinned(SocketCandidate),
    /// The platform's convention: one path, and on Linux, behind a session's, the system's.
    Convention(SocketCandidate, Option<SocketCandidate>),
}

impl Resolution {
    /// The first, the one path the daemon binds.
    pub(crate) fn into_first(self) -> SocketCandidate {
        let (Self::Pinned(first) | Self::Convention(first, _)) = self;
        first
    }
}

/// Where the socket is: at the path `cli_socket` names, the operator's `--socket`, else at
/// `$SPECTER_SOCK`, else by the platform's convention; or why a path an operator named can be no
/// socket's, in a sentence.
pub(crate) fn resolve(cli_socket: Option<&Path>) -> Result<Resolution, String> {
    resolve_with(cli_socket, |key| std::env::var_os(key))
}

/// [`resolve`] in the environment `getenv` reads: the entry its tests reach with their own.
fn resolve_with(
    cli_socket: Option<&Path>, getenv: impl Fn(&str) -> Option<OsString>,
) -> Result<Resolution, String> {
    // An empty one, as `export X=` leaves it, is not set.
    let env = |key: &str| getenv(key).filter(|value| !value.is_empty()).map(PathBuf::from);
    let named = cli_socket
        .map(|path| (path.to_owned(), "from --socket"))
        .or_else(|| Some((env("SPECTER_SOCK")?, "from SPECTER_SOCK")));
    match named {
        Some((path, source)) => validate(SocketCandidate {
            path,
            source,
            // It offers no `--socket`, as a convention's hint does: this path is an override.
            hint: "create the parent directory",
        })
        .map(Resolution::Pinned),
        None => Ok(convention(env)),
    }
}

/// Linux's: the session's, in the directory a login makes, and behind it the system's, which a
/// session's client reaches where no daemon of its session runs, in the one systemd makes for the
/// service (`RuntimeDirectory=`). A runtime directory that is not set, or that can hold no socket,
/// leaves the system's alone: nobody asked for it, so nobody is refused.
#[cfg(target_os = "linux")]
fn convention(env: impl Fn(&str) -> Option<PathBuf>) -> Resolution {
    let system = SocketCandidate {
        path: "/run/specter/specter.sock".into(),
        source: "system runtime",
        hint: "start the service, or pass --socket <path>",
    };
    let session = env("XDG_RUNTIME_DIR").and_then(|dir| {
        validate(SocketCandidate {
            path: dir.join("specter.sock"),
            source: "session runtime",
            hint: "log in again, or pass --socket <path>",
        })
        .ok()
    });
    match session {
        Some(session) => Resolution::Convention(session, Some(system)),
        None => Resolution::Convention(system, None),
    }
}

/// macOS's: in `/tmp`, for it sets no `$XDG_RUNTIME_DIR`, and gives no service a `/tmp` of its own.
#[cfg(target_os = "macos")]
fn convention(_: impl Fn(&str) -> Option<PathBuf>) -> Resolution {
    let default = SocketCandidate {
        path: "/tmp/specter.sock".into(),
        source: "default location",
        hint: "create the parent directory",
    };
    Resolution::Convention(default, None)
}

/// FreeBSD's: the system's, in the directory the rc script makes for the service (`start_precmd`).
#[cfg(target_os = "freebsd")]
fn convention(_: impl Fn(&str) -> Option<PathBuf>) -> Resolution {
    let system = SocketCandidate {
        path: "/var/run/specter/specter.sock".into(),
        source: "system runtime",
        hint: "start the service, or pass --socket <path>",
    };
    Resolution::Convention(system, None)
}

/// `candidate`, where its path can be a socket's; or why it cannot, in a sentence.
fn validate(candidate: SocketCandidate) -> Result<SocketCandidate, String> {
    let SocketCandidate { path, source, .. } = &candidate;
    // A relative one is another path in each directory that a daemon and a client start in.
    if !path.is_absolute() {
        return Err(format!("the socket path ({source}) is not absolute: {}", path.display()));
    }
    let len = path.as_os_str().len();
    if len > MAX_SOCKET_PATH_LEN {
        return Err(format!(
            "the socket path ({source}) is too long: {len} bytes exceeds the \
             {MAX_SOCKET_PATH_LEN}-byte limit (the bind-time staging suffix is reserved): {}",
            path.display()
        ));
    }
    Ok(candidate)
}

#[cfg(test)]
mod tests {
    use super::{MAX_SOCKET_PATH_LEN, Resolution, resolve_with};
    use std::ffi::OsString;
    use std::iter;
    use std::path::Path;

    /// [`resolve_with`] `cli_socket` in an environment of `vars` alone.
    fn resolved(cli_socket: Option<&str>, vars: &[(&str, &str)]) -> Result<Resolution, String> {
        resolve_with(cli_socket.map(Path::new), |key| {
            vars.iter().find_map(|&(name, value)| (name == key).then(|| OsString::from(value)))
        })
    }

    /// An absolute path of `len` bytes.
    fn path_of(len: usize) -> String {
        format!("/{}", "a".repeat(len - 1))
    }

    /// A path an operator names is taken alone, `--socket`'s before `$SPECTER_SOCK`'s; or, where it
    /// can be no socket's, is refused by where it came from, and no other is taken in its place.
    #[test]
    fn a_path_an_operator_names_is_taken_alone_or_refused_by_where_it_came_from() {
        let [longest, too_long] = [MAX_SOCKET_PATH_LEN, MAX_SOCKET_PATH_LEN + 1].map(path_of);
        for (cli_socket, env_socket, said) in [
            (Some("/run/cli.sock"), "/run/env.sock", "/run/cli.sock (from --socket)"),
            (None, "/run/env.sock", "/run/env.sock (from SPECTER_SOCK)"),
            (
                Some("s.sock"),
                "/run/env.sock",
                "the socket path (from --socket) is not absolute: s.sock",
            ),
            (None, "s.sock", "the socket path (from SPECTER_SOCK) is not absolute: s.sock"),
            (Some(&*longest), "", &*format!("{longest} (from --socket)")),
            (
                Some(&*too_long),
                "",
                &*format!(
                    "the socket path (from --socket) is too long: {} bytes exceeds the \
                     {MAX_SOCKET_PATH_LEN}-byte limit (the bind-time staging suffix is reserved): \
                     {too_long}",
                    MAX_SOCKET_PATH_LEN + 1
                ),
            ),
        ] {
            let told = match resolved(cli_socket, &[("SPECTER_SOCK", env_socket)]) {
                Ok(Resolution::Pinned(candidate)) => candidate.to_string(),
                Ok(Resolution::Convention(first, _)) => format!("the convention's {first}"),
                Err(refusal) => refusal,
            };
            assert_eq!(told, said, "{cli_socket:?}, {env_socket:?}");
        }
    }

    /// The convention's paths in an environment of `vars` alone, in the order a client tries them:
    /// each as a refusal names it, and its hint.
    fn conventional(vars: &[(&str, &str)]) -> Vec<String> {
        match resolved(None, vars) {
            Ok(Resolution::Convention(first, then)) => iter::once(first)
                .chain(then)
                .map(|candidate| format!("{candidate}: {}", candidate.hint))
                .collect(),
            other => panic!("{vars:?}: {other:?}"),
        }
    }

    /// On macOS and FreeBSD the convention is one path, whatever the environment says. An empty
    /// `$SPECTER_SOCK` names none.
    #[cfg(not(target_os = "linux"))]
    #[test]
    fn the_convention_is_one_path_whatever_the_environment_says() {
        let path = if cfg!(target_os = "macos") {
            "/tmp/specter.sock (default location): create the parent directory"
        } else {
            "/var/run/specter/specter.sock (system runtime): start the service, or pass --socket \
             <path>"
        };
        let vars = [("SPECTER_SOCK", ""), ("TMPDIR", "/x"), ("XDG_RUNTIME_DIR", "/x")];
        assert_eq!(conventional(&vars), [path]);
    }

    /// On Linux the convention is the session's path, and behind it the system's, which stands alone
    /// where the runtime directory is not set, is empty or relative, or leaves no room for a socket's
    /// path. An empty `$SPECTER_SOCK` names none.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_convention_is_the_sessions_path_and_behind_it_the_systems() {
        let session = "/run/user/1000/specter.sock (session runtime): log in again, or pass \
                       --socket <path>";
        let system = "/run/specter/specter.sock (system runtime): start the service, or pass \
                      --socket <path>";
        assert_eq!(conventional(&[("XDG_RUNTIME_DIR", "/run/user/1000")]), [session, system]);
        assert_eq!(conventional(&[("SPECTER_SOCK", "")]), [system], "neither is set");
        for unusable in ["", "run/user/1000", &path_of(MAX_SOCKET_PATH_LEN)] {
            assert_eq!(conventional(&[("XDG_RUNTIME_DIR", unusable)]), [system], "{unusable:?}");
        }
    }
}
