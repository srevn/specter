//! Client-side connect + framing helpers.
//!
//! Single source of socket-timeout policy: every verb handler reaches the daemon through
//! [`Verb::dial`], which resolves the socket-path policy ([`crate::ipc::resolve`]) and connects —
//! pinning the one explicit override, or probing the per-platform convention cascade and taking the
//! first path that answers. The chosen connection is armed with a 5s read deadline and a 2s write
//! deadline. A daemon that takes longer than either to respond is operator-visibly hung; surfacing
//! the deadline is better than a silent indefinite park.
//!
//! # Framing
//!
//! Requests and responses are line-delimited JSON, one object per line — the shared framing contract
//! owned by [`crate::ipc::framing::encode_line`]. [`write_request`] serialises + appends LF + writes
//! in one `write_all`. [`read_response`] reads through a [`BufReader`] until a newline, then
//! strict-parses via [`crate::ipc::framing::parse_strict`].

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
use crate::ipc::protocol::{ResponsePayload, WireRequest};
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

/// Serialise a [`WireRequest`] to a single LF-delimited line and write it in one [`Write::write_all`]
/// call.
///
/// The atomic single-write matters for framing correctness: a partial write would leave the daemon
/// parsing half a JSON object next time the conn is readable, and serde's compact serializer (used
/// by [`encode_line`]) emits the object without internal newlines so the daemon's LF-splitter only
/// ever sees the trailing frame delimiter. The wrapper's [`crate::ipc::framing::InfallibleSerialize`]
/// bound asserts the `Vec<u8>`-build cannot fail for [`WireRequest`] (audited at the impl site in
/// [`crate::ipc::protocol`]), so the only fallible step here is [`Write::write_all`].
pub(crate) fn write_request(stream: &mut UnixStream, request: &WireRequest) -> io::Result<()> {
    stream.write_all(&encode_line(request))
}

/// Read the daemon's next JSON line and parse it as a [`ResponsePayload`]. Trailing newlines are
/// tolerated (the daemon always emits one; future framing tweaks shouldn't break clients).
///
/// Strict parse via [`parse_strict`]: a daemon-bug response carrying a stale field name surfaces as
/// [`io::ErrorKind::InvalidData`] (the boundary's uniform parse-failure shape) rather than silently
/// dropping the unknown key. Symmetric with the daemon-side request gate so an unknown field is a
/// deterministic, debuggable failure in either direction.
pub(crate) fn read_response(stream: &mut UnixStream) -> io::Result<ResponsePayload> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let read = reader.read_line(&mut line)?;
    if read == 0 {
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

    /// Operator-error text on stderr, `specter <verb>: <message>` — a transport-stage failure, an
    /// unknown-name report. Painted [`style::ERROR`] (red). The caller owns the exit code.
    pub(crate) fn emit_error(self, message: fmt::Arguments<'_>) {
        emit_stderr(self.client, style::ERROR, format_args!("specter {}: {message}", self.name));
    }

    /// [`Self::emit_error`], then the failure exit code (`1`): callers `return verb.fail(…)`.
    pub(crate) fn fail(self, message: fmt::Arguments<'_>) -> ExitCode {
        self.emit_error(message);
        ExitCode::from(1)
    }

    /// A stderr *hint* — a help continuation that follows an error line but is not itself one (e.g.
    /// `tail`'s `Known filters: …` listing the wire vocabulary), so it takes no prefix. Painted
    /// [`style::SECONDARY`] (dimmed) so it reads as guidance, not alarm, and stays visually distinct
    /// from the [`style::ERROR`] line it trails.
    pub(crate) fn emit_hint(self, message: fmt::Arguments<'_>) {
        emit_stderr(self.client, style::SECONDARY, message);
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
            ResponsePayload::Err { code, error } => {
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

    /// The single resolve-and-connect seam both client verb families route through — the one-shot
    /// family ([`Self::round_trip`]) and the streaming family
    /// ([`crate::ipc::client::subscribe::open`], [`crate::ipc::client::subscribe::open_watch`]).
    ///
    /// Resolve the socket-path policy ([`resolve::resolve`], reading `--socket` then `$SPECTER_SOCK`
    /// then the per-platform convention through the one [`resolve::env_os`] touchpoint the daemon
    /// shares), then [`connect_daemon`] it (pinning the override or probing the cascade, applying
    /// the read/write deadlines). Either stage's failure — a [`resolve::ResolveError`] (a relative
    /// or over-long override) or a [`ConnectFailure`] (the override / every cascade candidate
    /// refusing) — fails the verb with the error's own message.
    pub(crate) fn dial(self) -> Result<UnixStream, ExitCode> {
        let resolution = resolve::resolve(self.client.socket.as_deref(), resolve::env_os)
            .map_err(|error| self.fail(format_args!("{error}")))?;
        connect_daemon(resolution).map_err(|failure| self.fail(format_args!("{failure}")))
    }

    /// Stereotyped one-shot round trip — [`Self::dial`] the daemon, write the request, read the
    /// response. A send or receive failure fails the verb under its stage's prefix (`specter <verb>:
    /// <stage>: <io::Error>`).
    pub(crate) fn round_trip(self, request: &WireRequest) -> Result<ResponsePayload, ExitCode> {
        let mut stream = self.dial()?;
        write_request(&mut stream, request)
            .map_err(|error| self.fail(format_args!("send failed: {error}")))?;
        read_response(&mut stream)
            .map_err(|error| self.fail(format_args!("receive failed: {error}")))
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

    /// Render `value` to stdout in the operator's chosen format — the single source of the
    /// Human/Json + Styler-resolution + buffered-write triad every data verb (`status` / `list` /
    /// `show`) shares.
    ///
    /// `Human` resolves the stdout [`Styler`] once ([`Self::stdout_styler`]) and threads it into
    /// `render` — a pure writer that appends into a fresh buffer — then writes the buffer to a locked
    /// stdout in one pass. `Json` re-serialises `value` through its wire carrier so the bytes match
    /// the daemon's own emission, and never consults the Styler.
    ///
    /// Returns `Ok(())` once the response is delivered — *or* once a downstream consumer closes the
    /// pipe (`head -1`, `grep -q`, …): a broken pipe is the operator's reader stopping, not a daemon
    /// fault, so it is the same graceful success the streaming verbs (`tail` / `wait`) already grant.
    /// Any other write failure fails the verb (`specter <verb>: write failed: …`). The caller owns
    /// the *success* exit code (`show` derives `Unknown → 1` from the response arm), so this never
    /// fabricates one.
    ///
    /// Locking stdout once and writing through [`Write::write_all`] + [`Write::flush`] is deliberate:
    /// `print!` / `println!` panic on a broken pipe (Rust ignores `SIGPIPE`), whereas the explicit
    /// write/flush surfaces it as an `io::Error` this maps to a clean exit.
    pub(crate) fn try_render_response<T: Serialize>(
        self, output: OutputFormat, value: &T, render: impl FnOnce(&mut String, &T, Styler),
    ) -> Result<(), ExitCode> {
        let mut stdout = io::stdout().lock();
        let written = match output {
            OutputFormat::Human => {
                let mut buf = String::new();
                render(&mut buf, value, self.stdout_styler());
                stdout.write_all(buf.as_bytes())
            }
            OutputFormat::Json => {
                let json = serde_json::to_string(value).expect("response always serializes");
                stdout.write_all(json.as_bytes()).and_then(|()| stdout.write_all(b"\n"))
            }
        };
        match written.and_then(|()| stdout.flush()) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(()),
            Err(error) => Err(self.fail(format_args!("write failed: {error}"))),
        }
    }

    /// [`Self::try_render_response`] for a verb whose successful render is always exit `0` — `status`
    /// and `list`. `show` does not use it: its exit code derives from the response arm (`Unknown →
    /// 1`).
    pub(crate) fn render_response<T: Serialize>(
        self, output: OutputFormat, value: &T, render: impl FnOnce(&mut String, &T, Styler),
    ) -> ExitCode {
        match self.try_render_response(output, value, render) {
            Ok(()) => ExitCode::SUCCESS,
            Err(code) => code,
        }
    }
}
