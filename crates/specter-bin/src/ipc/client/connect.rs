//! How a client verb reaches the daemon, asks it ([`Verb::ask`]), and tells the operator what came
//! of it.
//!
//! The daemon is found by the socket-path policy it was bound by ([`crate::ipc::resolve`]): the one
//! path an operator pinned, or the first of the platform's convention that answers. A request is
//! one line and its answer another ([`crate::ipc::framing`]), waited for no longer than
//! [`ANSWER_WAIT`]: a daemon that takes longer is held, and is said not to have answered, where a
//! wait without end would say nothing.

use anstyle::Style;
use serde::Serialize;
use specter_config::{ClientArgs, DisplayDuration, OutputFormat};
use std::fmt::{self, Write as _};
use std::io::{self, BufRead as _, BufReader, ErrorKind, Read, Write as _};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use crate::ipc::framing::{encode_line, parse_strict};
use crate::ipc::protocol::{RequestRefusal, ResponsePayload, WireRequest};
use crate::ipc::render::style::{self, Stream, Styler};
use crate::ipc::resolve::{self, Resolution};

/// How long a verb waits for its answer. The daemon gives each on its one thread, within
/// milliseconds: past this it is held.
const ANSWER_WAIT: Duration = Duration::from_secs(5);

/// A verb's connection to the daemon: what it asks there, and what the daemon says, a line at a time,
/// the answer and then, to a subscribe, its stream.
///
/// What the daemon said stands to be read though it has closed the connection since, and a read alone
/// tells that it has: a send made there, or an option set, fails on one kernel or another, and is
/// no failure of the verb's.
pub(crate) struct Conn {
    reader: BufReader<TimedStream>,
    /// The line being read, its allocation kept from one to the next.
    line: String,
}

impl Conn {
    fn new(stream: UnixStream) -> Self {
        Self { reader: BufReader::new(TimedStream { stream, until: None }), line: String::new() }
    }

    /// A connection to the daemon, its socket found ([`resolve::resolve`]) by `socket`, the
    /// operator's `--socket`, then `$SPECTER_SOCK`, then the platform's convention; or why there is
    /// none, in a sentence.
    ///
    /// A path an operator named is tried alone: where nobody answers it is theirs to mend, and no
    /// other daemon is asked in its place. Of the convention's the first that answers is taken. A
    /// connect is all there is to ask of one: a dead daemon's socket refuses it, and one that hangs
    /// takes it, and is said not to have answered rather than passed by.
    fn dial(socket: Option<&Path>) -> Result<Self, String> {
        let resolution =
            resolve::resolve(socket, resolve::env_os).map_err(|error| error.to_string())?;
        match resolution {
            Resolution::Pinned(candidate) => UnixStream::connect(&candidate.path)
                .map(Self::new)
                .map_err(|error| format!("cannot connect to {candidate}: {error}")),
            Resolution::Cascade(candidates) => {
                let mut why = String::from("cannot reach the daemon; tried:");
                for candidate in candidates {
                    match UnixStream::connect(&candidate.path) {
                        Ok(stream) => return Ok(Self::new(stream)),
                        Err(error) => {
                            let _ = write!(why, "\n    {candidate}: {error}");
                        }
                    }
                }
                Err(why)
            }
        }
    }

    /// Ask `request`, and read its answer, waited for as long as `within`; or why there is none, in
    /// a sentence.
    fn ask(&mut self, request: &WireRequest, within: Duration) -> Result<ResponsePayload, String> {
        // A send that fails leaves the read to say why: a daemon with no place for a client tells
        // it so, and closes before it is asked (`ErrorCode::Busy`). None waits: a name and a few
        // words are less than a socket holds unread.
        let _ = self.reader.get_mut().stream.write_all(&encode_line(request));
        match self.read_line(Some(Instant::now() + within), |line| parse_strict(line.as_bytes())) {
            Ok(Some(answer)) => Ok(answer),
            Ok(None) => Err("the daemon closed the connection before it answered".to_owned()),
            Err(error) if error.kind() == ErrorKind::TimedOut => {
                Err(format!("the daemon has not answered in {}", DisplayDuration(within)))
            }
            Err(error) => Err(format!("cannot read the daemon's answer: {error}")),
        }
    }

    /// The daemon's next line, as `parse` reads it, waited for until `until`, or for good under
    /// `None`; `None` once the daemon has closed the connection, midway through a line or not.
    ///
    /// # Errors
    ///
    /// `TimedOut` once `until` has passed, whatever stands to be read, and what had come of a line
    /// is lost; `InvalidData` on a line that `parse` refuses, past which the next can be read; and
    /// the read's own.
    pub(crate) fn read_line<T>(
        &mut self, until: Option<Instant>, parse: impl FnOnce(&str) -> Result<T, serde_json::Error>,
    ) -> io::Result<Option<T>> {
        let stream = self.reader.get_mut();
        stream.until = until;
        // Asked here too: a line that stands read already is read off no socket.
        stream.left()?;
        self.line.clear();
        self.reader.read_line(&mut self.line)?;
        self.line
            .strip_suffix('\n')
            .map(parse)
            .transpose()
            .map_err(|error| io::Error::new(ErrorKind::InvalidData, error))
    }
}

/// A [`Conn`]'s socket, read until an instant: each read is given what is left, so neither a line
/// that comes in pieces nor a verb that is stopped and resumed waits any longer.
struct TimedStream {
    stream: UnixStream,
    /// None, for good.
    until: Option<Instant>,
}

impl TimedStream {
    /// How long a read may wait, for good under `None`; `TimedOut` where nothing is left, which std
    /// refuses as a timeout, by the very kind that [`Self::read`] passes by.
    fn left(&self) -> io::Result<Option<Duration>> {
        match self.until.map(|until| until.saturating_duration_since(Instant::now())) {
            Some(Duration::ZERO) => Err(ErrorKind::TimedOut.into()),
            left => Ok(left),
        }
    }
}

impl Read for TimedStream {
    /// Reads none once the daemon has closed the connection, and fails with `TimedOut` once `until`
    /// has passed, by whatever word the kernel tells either.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // xnu takes no option on a socket both of whose ends are shut (`bsd/kern/uipc_socket.c`
        // `sosetoptlock`), and no read of one waits.
        if let Err(error) = self.stream.set_read_timeout(self.left()?)
            && error.kind() != ErrorKind::InvalidInput
        {
            return Err(error);
        }
        self.stream.read(buf).or_else(|error| match error.kind() {
            ErrorKind::WouldBlock => Err(ErrorKind::TimedOut.into()),
            // A close over what was asked and not read, which a read is told once: by Linux
            // (`net/unix/af_unix.c` `unix_release_sock`), and by FreeBSD where the daemon had not
            // taken the client in (`sys/kern/uipc_usrreq.c` `unp_drop`).
            ErrorKind::ConnectionReset | ErrorKind::BrokenPipe => Ok(0),
            _ => Err(error),
        })
    }
}

/// One whole stderr line in one semantic `role`: resolves the stderr [`Styler`] from the operator's
/// `--color` choice + the stderr TTY / environment gate, then paints `role` over the line; under a
/// plain Styler the painted adapter is a byte-identical passthrough. [`fmt::Arguments`] keeps the
/// call zero-allocation.
fn emit_stderr(client: &ClientArgs, role: Style, message: fmt::Arguments<'_>) {
    let styler = style::resolve(client.color, Stream::Stderr);
    eprintln!("{}", styler.paint(role, message));
}

/// One run of a client verb: the operator's client arguments, and the command's name (`"status"`,
/// `"list"`, …), which opens every error line the verb prints (`specter <verb>: …`). Each helper
/// that prints for a verb is a method of it, so the prefix is written here alone.
///
/// The name is `&'static str` so a borrowed runtime string cannot leak into the prefix.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Verb<'a> {
    client: &'a ClientArgs,
    name: &'static str,
}

impl<'a> Verb<'a> {
    pub(crate) const fn new(client: &'a ClientArgs, name: &'static str) -> Self {
        Self { client, name }
    }

    /// Operator-error text on stderr, `specter <verb>: <message>` — a transport-stage failure, a
    /// `wait` whose watch left. Painted [`style::ERROR`] (red). The caller owns the exit code.
    pub(crate) fn emit_error(self, message: fmt::Arguments<'_>) {
        emit_stderr(self.client, style::ERROR, format_args!("specter {}: {message}", self.name));
    }

    /// [`Self::emit_error`], then the failure exit code (`1`): callers `return verb.fail(…)`.
    pub(crate) fn fail(self, message: fmt::Arguments<'_>) -> ExitCode {
        self.emit_error(message);
        ExitCode::from(1)
    }

    /// The stdout [`Styler`] the operator's `--color` choice and the stdout TTY / environment gate
    /// pick: every `-o human` render paints through it.
    pub(crate) fn stdout_styler(self) -> Styler {
        style::resolve(self.client.color, Stream::Stdout)
    }

    /// Render a [`ResponsePayload`] the verb cannot use — the daemon's structured
    /// [`ResponsePayload::Err`], or any variant other than the one expected — and yield the failure
    /// exit code (`1`):
    ///
    /// - [`ResponsePayload::Err`] → `specter <verb>: <code>: <error>`. The closed-set `code` renders
    ///   its stable wire token (scripts branch on it); `error` is the human amplification.
    /// - any other variant → `specter <verb>: unexpected response: <debug>` — a daemon-bug signal
    ///   surfaced loudly, not coerced.
    ///
    /// The `code` paints [`style::ERROR_CODE`] (bold) so it stands out from the surrounding
    /// [`style::ERROR`] amplification the operator scripts against; the three painted spans are
    /// siblings, never nested. Under a plain Styler the line is byte-identical to the unpainted one.
    pub(crate) fn fail_response(self, payload: ResponsePayload) -> ExitCode {
        match payload {
            ResponsePayload::Err(RequestRefusal { code, error }) => {
                let styler = style::resolve(self.client.color, Stream::Stderr);
                eprintln!(
                    "{}{}{}",
                    styler.paint(style::ERROR, format_args!("specter {}: ", self.name)),
                    styler.paint(style::ERROR_CODE, code),
                    styler.paint(style::ERROR, format_args!(": {error}")),
                );
                ExitCode::from(1)
            }
            other => self.fail(format_args!("unexpected response: {other:?}")),
        }
    }

    /// Ask the daemon `request`, on a connection of its own: its answer, and the connection, for
    /// the lines behind it. Where there is none, the verb fails, and says why.
    pub(crate) fn ask(self, request: &WireRequest) -> Result<(ResponsePayload, Conn), ExitCode> {
        Conn::dial(self.client.socket.as_deref())
            .and_then(|mut conn| Ok((conn.ask(request, ANSWER_WAIT)?, conn)))
            .map_err(|why| self.fail(format_args!("{why}")))
    }

    /// [`Self::ask`], for a verb that asks once.
    pub(crate) fn round_trip(self, request: &WireRequest) -> Result<ResponsePayload, ExitCode> {
        self.ask(request).map(|(response, _)| response)
    }

    /// One-shot round-trip for a verb whose successful response is the unit-shaped
    /// [`ResponsePayload::Ok`] — `disable`, `enable`, `reload`, `absorb`, and any future verb whose
    /// ack carries no payload. [`ResponsePayload::Ok`] is exit `0`; every other variant routes
    /// through [`Self::fail_response`].
    pub(crate) fn one_shot_unit(self, request: &WireRequest) -> ExitCode {
        match self.round_trip(request) {
            Ok(ResponsePayload::Ok) => ExitCode::SUCCESS,
            Ok(payload) => self.fail_response(payload),
            Err(code) => code,
        }
    }

    /// Print `value`, what the daemon had for the verb, to stdout: as `render` writes it, painted
    /// by [`Self::stdout_styler`]; or as JSON, an answer's as the daemon wrote it less the `kind`
    /// that tags it.
    ///
    /// Exits `0` once it is written, or once the reader of a pipe has closed it (`head -1`, `grep
    /// -q`), who has what they wanted. Any other failure to write fails the verb (`specter <verb>:
    /// write failed: …`).
    pub(crate) fn render_response<T: Serialize>(
        self, output: OutputFormat, value: &T, render: impl FnOnce(&mut String, &T, Styler),
    ) -> ExitCode {
        // Written by hand: `print!` panics where the pipe is closed.
        let mut stdout = io::stdout().lock();
        let written = match output {
            OutputFormat::Human => {
                let mut buf = String::new();
                render(&mut buf, value, self.stdout_styler());
                stdout.write_all(buf.as_bytes())
            }
            OutputFormat::Json => {
                // A verb renders a payload of `ResponsePayload`, whose marker says none can fail.
                let json = serde_json::to_string(value).expect("response always serializes");
                stdout.write_all(json.as_bytes()).and_then(|()| stdout.write_all(b"\n"))
            }
        };
        match written.and_then(|()| stdout.flush()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
            Err(error) => self.fail(format_args!("write failed: {error}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ANSWER_WAIT, Conn};
    use crate::ipc::framing::encode_line;
    use crate::ipc::protocol::WireRequest;
    use std::io::{ErrorKind, Write as _};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::thread;
    use std::time::{Duration, Instant};

    /// A verb is told what its daemon said, though that had closed the connection before the verb
    /// asked, or over what it had not read; of an answer this build cannot read, why; and where there
    /// is none, that the daemon closed the connection, midway through its answer or not, or that it
    /// has not answered, and in how long.
    #[test]
    fn a_verb_is_told_what_became_of_its_answer() {
        const BUSY: &str = "{\"kind\":\"err\",\"code\":\"busy\",\"error\":\"full\"}\n";
        const CLOSED: &str = "the daemon closed the connection before it answered";
        let told = |stream, within| match Conn::new(stream).ask(&WireRequest::Status, within) {
            Ok(answer) => String::from_utf8(encode_line(&answer)).expect("an answer is text"),
            Err(why) => why,
        };
        for (said, what) in [
            (BUSY, BUSY),
            (
                "{\"kind\":\"ok\",\"more\":1}\n",
                "cannot read the daemon's answer: unknown field `more` at ``",
            ),
            ("", CLOSED),
            ("{\"kind\":\"o", CLOSED),
        ] {
            for unread in ["", "x"] {
                let (mut stream, mut daemon) = UnixStream::pair().expect("a pair of sockets");
                stream.write_all(unread.as_bytes()).expect("what the daemon leaves unread");
                daemon.write_all(said.as_bytes()).expect("what the daemon says");
                drop(daemon);
                assert_eq!(told(stream, ANSWER_WAIT), what, "{said:?}, {unread:?} left unread");
            }
        }
        let (stream, _daemon) = UnixStream::pair().expect("a pair of sockets");
        assert_eq!(told(stream, Duration::from_millis(20)), "the daemon has not answered in 20ms");
    }

    /// A daemon that ends with a client it has not taken in, which has asked, has closed its
    /// connection as it does any other.
    #[test]
    fn a_client_never_taken_in_reads_its_connections_end() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let path = dir.path().join("specter.sock");
        let listener = UnixListener::bind(&path).expect("a socket");
        let mut conn = Conn::new(UnixStream::connect(&path).expect("a client"));
        conn.reader.get_mut().stream.write_all(b"x").expect("what it asks");
        drop(listener);
        let line = conn.read_line(None, str::parse::<serde_json::Value>);
        assert!(matches!(line, Ok(None)), "{line:?}");
    }

    /// A line that comes in pieces is waited for no longer than a whole one: each piece is given
    /// what is left of the time, and not the time again.
    #[test]
    fn a_line_in_pieces_is_waited_for_no_longer_than_a_whole_one() {
        let (stream, mut daemon) = UnixStream::pair().expect("a pair of sockets");
        // It ends no line, for as long as anybody reads.
        let daemon = thread::spawn(move || {
            while daemon.write_all(b"x").is_ok() {
                thread::sleep(Duration::from_millis(5));
            }
        });
        let mut conn = Conn::new(stream);
        let until = Instant::now() + Duration::from_millis(50);
        let line = conn.read_line(Some(until), str::parse::<serde_json::Value>);
        assert_eq!(line.map_err(|error| error.kind()), Err(ErrorKind::TimedOut));
        drop(conn);
        daemon.join().expect("the daemon's end");
    }
}
