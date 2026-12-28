//! How a client verb reaches the daemon, asks it ([`Verb::ask`]), and tells the operator what came
//! of it.
//!
//! The daemon is found by the socket-path policy it was bound by ([`crate::ipc::resolve`]): the one
//! path an operator pinned, or the first of the platform's convention that answers. A request is
//! one line and its answer another ([`crate::ipc::framing`]), the one written under a deadline of
//! 2s and the other read under one of 5s: a daemon that takes longer is hung, and is said to be,
//! where a wait without end would say nothing.

use anstyle::Style;
use serde::Serialize;
use specter_config::{ClientArgs, OutputFormat};
use std::fmt;
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use crate::ipc::framing::{encode_line, parse_strict};
use crate::ipc::protocol::{RequestRefusal, ResponsePayload, WireRequest};
use crate::ipc::render::style::{self, Stream, Styler};
use crate::ipc::resolve::{self, Resolution, SocketCandidate};

/// Read deadline — the daemon's mio-reactor tick runs in sub-ms to ms under healthy load; 5s covers
/// mio-tick contention under a heavily-loaded reactor without becoming an operator-visible "hung"
/// feel. The daemon answers inline on the reactor thread, so every operator verb has the same horizon
/// regardless of server load.
const READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Write deadline — the client's outgoing request is small (sub-KB), so the timeout's primary role
/// is symmetry: a daemon that refuses to drain its accept queue surfaces as a write timeout rather
/// than a hung `write_all`. 2s rides out scheduler contention on a busy reactor without masking a
/// hung socket.
const WRITE_TIMEOUT: Duration = Duration::from_secs(2);

/// Connect to the daemon's IPC socket and apply read/write timeouts. The two timeouts are
/// non-overlapping: read covers the daemon-to-client direction (response latency), write covers the
/// client-to-daemon direction (request shipping). Errors propagate the underlying `io::ErrorKind`
/// so the verb handler can render the operator-visible cause precisely.
fn open(socket: &Path) -> io::Result<UnixStream> {
    let stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(READ_TIMEOUT))?;
    stream.set_write_timeout(Some(WRITE_TIMEOUT))?;
    Ok(stream)
}

/// The daemon's next line off `reader`, read as its response ([`parse_strict`]): `InvalidData` where
/// it is none, or holds a key this build does not know, and `UnexpectedEof` where the daemon closed
/// the connection first.
fn read_response(reader: &mut impl BufRead) -> io::Result<ResponsePayload> {
    let mut line = String::new();
    if reader.read_line(&mut line)? == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "daemon closed connection before responding",
        ));
    }
    parse_strict(line.trim_end_matches('\n').as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Why the client could not reach the daemon. Mirrors the two [`Resolution`] shapes so the operator
/// message matches what they asked for: an explicit override that didn't answer, versus a convention
/// cascade where no candidate did. Renders through the shared [`crate::ipc::resolve::SocketSource`]
/// vocab — the same labels the daemon's `BindFailure` uses, so both sides name a path the same way.
/// Never escapes [`Verb::dial`], which folds it to an [`ExitCode`] after rendering; module-private
/// accordingly.
#[derive(Debug)]
enum ConnectFailure {
    /// An explicit `--socket` / `$SPECTER_SOCK` path that refused or was absent. There is no
    /// fall-through — a stale override is the operator's to fix, never silently retargeted.
    Pinned { candidate: SocketCandidate, error: io::Error },
    /// Every convention candidate was probed and none answered. `tried` is non-empty (a
    /// [`Resolution::Cascade`] always carries a head), in probe order.
    Exhausted { tried: Vec<(SocketCandidate, io::Error)> },
}

impl fmt::Display for ConnectFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pinned { candidate, error } => write!(
                f,
                "cannot connect to {} ({}): {error}",
                candidate.path.display(),
                candidate.source.label(),
            ),
            // One indented `<path> (<label>): <errno>` line per probed candidate, so the operator
            // sees every path that was tried and why each refused.
            Self::Exhausted { tried } => {
                f.write_str("cannot reach the daemon; tried:")?;
                for (candidate, error) in tried {
                    write!(
                        f,
                        "\n    {} ({}): {error}",
                        candidate.path.display(),
                        candidate.source.label(),
                    )?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for ConnectFailure {}

/// Turn a resolved [`Resolution`] into a live daemon connection.
///
/// The winning candidate *moves* into the returned stream's lifetime and the losers move into the
/// [`ConnectFailure::Exhausted`] `tried` list — no path is cloned. Variant-directed:
///
/// - [`Resolution::Pinned`] — one [`open`] attempt; its failure is the operator's own path not
///   answering, never a fall-through.
/// - [`Resolution::Cascade`] — probe head-then-tail, returning the first candidate whose [`open`]
///   succeeds. Falls through on a connect failure of *any* kind (refused, absent, `EACCES`) but never
///   on success: a live-but-hung session daemon wins the probe and later trips the read deadline
///   rather than being silently bypassed for a different daemon. Connecting *is* the liveness test
///   — a stale socket whose daemon crashed refuses and the probe transparently reaches the next
///   candidate, with no probe-then-reconnect TOCTOU.
fn connect_daemon(resolution: Resolution) -> Result<UnixStream, ConnectFailure> {
    match resolution {
        Resolution::Pinned(candidate) => {
            open(&candidate.path).map_err(|error| ConnectFailure::Pinned { candidate, error })
        }
        Resolution::Cascade(candidates) => {
            let mut tried = Vec::new();
            for candidate in candidates {
                match open(&candidate.path) {
                    Ok(stream) => return Ok(stream),
                    Err(error) => tried.push((candidate, error)),
                }
            }
            Err(ConnectFailure::Exhausted { tried })
        }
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

    /// Connect to the daemon: its socket found ([`resolve::resolve`]: `--socket`, then
    /// `$SPECTER_SOCK`, then the platform's convention) and opened ([`connect_daemon`]). A path that
    /// can be no socket's, or one no daemon answers at, fails the verb in the error's own words.
    fn dial(self) -> Result<UnixStream, ExitCode> {
        let resolution = resolve::resolve(self.client.socket.as_deref(), resolve::env_os)
            .map_err(|error| self.fail(format_args!("{error}")))?;
        connect_daemon(resolution).map_err(|failure| self.fail(format_args!("{failure}")))
    }

    /// Ask the daemon `request`, on a connection of its own: its response, and the reader that came
    /// through, which is the connection from here on, for the lines of a stream may stand read behind
    /// the response.
    ///
    /// A send or a receive that fails fails the verb by its name (`specter <verb>: receive failed:
    /// …`).
    pub(crate) fn ask(
        self, request: &WireRequest,
    ) -> Result<(ResponsePayload, BufReader<UnixStream>), ExitCode> {
        let mut stream = self.dial()?;
        stream
            .write_all(&encode_line(request))
            .map_err(|error| self.fail(format_args!("send failed: {error}")))?;
        let mut reader = BufReader::new(stream);
        let response = read_response(&mut reader)
            .map_err(|error| self.fail(format_args!("receive failed: {error}")))?;
        Ok((response, reader))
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
