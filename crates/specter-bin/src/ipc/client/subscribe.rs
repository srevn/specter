//! Subscribe-arm scaffold shared by `specter tail` and `specter wait`.
//!
//! Both verbs open a connection, write a [`WireRequest::Subscribe`], read + validate the
//! [`ResponsePayload::SubscribeAck`] line, and then loop reading line-delimited [`WireLine`]s. The
//! pre-loop work is identical; this module owns it: `tail` opens the stream under the tags its
//! filters name ([`open`]), `wait` one watch's under the tags it returns at ([`open_watch`]), which
//! also hands back the number the daemon resolved the watch's name to.
//!
//! The post-ack stream loop diverges between the two verbs:
//!
//! - `tail` reads indefinitely until EOF or I/O error; the deadline is cleared once after open via
//!   [`Subscription::set_read_timeout`].
//! - `wait` re-applies the deadline before every read so the `--timeout` budget is honoured; EOF
//!   without a match is a distinct outcome from a deadline-fired timeout (the consumer sees
//!   `Ok(None)` versus a `WouldBlock`/`TimedOut` error).
//!
//! Both behaviours land on the [`Subscription::read_next`] + [`Subscription::set_read_timeout`]
//! surface here.

use compact_str::CompactString;
use specter_core::{DiagnosticTag, WatchId};
use std::io::{self, BufRead, BufReader};
use std::os::unix::net::UnixStream;
use std::process::ExitCode;
use std::time::Duration;

use crate::ipc::client::connect::{self, Verb};
use crate::ipc::framing::parse_strict;
use crate::ipc::protocol::{ResponsePayload, WireRequest};
use crate::ipc::wire::WireLine;

/// Live subscription over a daemon connection: post-ack, ready for streamed [`WireLine`] reads.
///
/// Drops the underlying [`UnixStream`] on `drop`. The daemon's mio reactor observes the peer-side
/// close on the next read drain and terminates the corresponding per-conn entry, dropping the
/// subscriber from the fan-out map on the same tick. No explicit "unsubscribe" verb is required.
///
/// `line_buf` is the reused inbound line buffer — [`Self::read_next`] clears it before each
/// [`BufRead::read_line`] so the per-event allocation collapses to zero after the first read sizes
/// the heap. Symmetric with [`crate::ipc::client::tail`]'s reused render buffer on the outbound side.
pub(crate) struct Subscription {
    reader: BufReader<UnixStream>,
    line_buf: String,
}

/// Open the stream under `tags`: the lines the daemon narrates under them, every line where they
/// are none (the `tail` shape).
pub(crate) fn open(verb: Verb<'_>, tags: Vec<DiagnosticTag>) -> Result<Subscription, ExitCode> {
    handshake(verb, None, tags).map(|(subscription, _)| subscription)
}

/// Open the stream of the watch `name` under `tags`, and the number the daemon resolved the name
/// to. The name is resolved inside the Subscribe handler, so a `disable` either lands before it,
/// answered `WireErrorCode::UnknownWatch`, or after, said as `WatchDetached` on the stream. An ack
/// that names no watch answers no named subscribe: it fails here, where a wait reading it would never
/// see its watch's own detach.
pub(crate) fn open_watch(
    verb: Verb<'_>, name: CompactString, tags: Vec<DiagnosticTag>,
) -> Result<(Subscription, WatchId), ExitCode> {
    match handshake(verb, Some(name), tags)? {
        (subscription, Some(target)) => Ok((subscription, target)),
        (_, None) => Err(verb.fail(format_args!("subscribe ack named no watch"))),
    }
}

/// Open a daemon connection, ship the Subscribe request, validate the ack, and return a
/// [`Subscription`] ready for the stream loop beside the watch the ack names.
///
/// Every failure path fails `verb` (`tail` / `wait`) under its prefix: the connect stage through
/// [`Verb::dial`] (the seam shared with the one-shot verbs), the remaining transport stages through
/// [`Verb::fail`], the ack tail through [`Verb::fail_response`]. Call sites `return code` directly.
fn handshake(
    verb: Verb<'_>, name: Option<CompactString>, tags: Vec<DiagnosticTag>,
) -> Result<(Subscription, Option<WatchId>), ExitCode> {
    let mut stream = verb.dial()?;

    // Ship the Subscribe through the same write helper status/list/show use — JSON line + LF in one
    // `write_all`. Symmetric with the one-shot verbs so a daemon-side parse-error path is identical.
    connect::write_request(&mut stream, &WireRequest::Subscribe { name, tags })
        .map_err(|error| verb.fail(format_args!("send failed: {error}")))?;

    // BufReader wraps the stream by ownership. The ack uses the connect-time 5s read deadline
    // (mirrors `Verb::round_trip`); the caller overrides it once the stream is open — `tail` clears
    // to indefinite, `wait` re-applies the remaining `--timeout` budget before each read.
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let read = reader
        .read_line(&mut line)
        .map_err(|error| verb.fail(format_args!("receive failed: {error}")))?;
    if read == 0 {
        return Err(verb.fail(format_args!("daemon closed connection before ack")));
    }
    let payload: ResponsePayload = parse_strict(line.trim_end_matches('\n').as_bytes())
        .map_err(|error| verb.fail(format_args!("parse ack failed: {error}")))?;
    match payload {
        ResponsePayload::SubscribeAck { id } => {
            Ok((Subscription { reader, line_buf: String::new() }, id))
        }
        other => Err(verb.fail_response(other)),
    }
}

impl Subscription {
    /// Set the read deadline on the underlying socket. `None` clears any prior deadline (used by
    /// `tail` once after open). `wait` calls this before every iteration with the remaining
    /// `--timeout` budget.
    ///
    /// Goes through [`BufReader::get_mut`] because [`UnixStream::set_read_timeout`] is a syscall on
    /// the underlying fd; the buffered-reader layer has no timeout knob of its own. The reader's
    /// internal buffer is preserved across this call — a partial line in the buffer (the daemon's
    /// last dispatch landed before a deadline fired) is still readable on the next successful
    /// `read_next`.
    pub(crate) fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        self.reader.get_mut().set_read_timeout(timeout)
    }

    /// Read the next streamed line, parse to [`WireLine`].
    ///
    /// - `Ok(Some(wire))` — a complete line parsed cleanly.
    /// - `Ok(None)` — EOF; the daemon closed the connection (per-conn teardown on driver shutdown,
    ///   or peer-initiated close).
    /// - `Err(io::Error)` — any other failure. A JSON parse failure maps to `ErrorKind::InvalidData`,
    ///   mirroring [`connect::read_response`]'s discipline so callers can distinguish "transport
    ///   broken" from "daemon sent malformed JSON" with one error type.
    ///
    /// The inbound line buffer is reused across calls — `clear` preserves the previously-grown heap
    /// so subsequent lines pay no allocation. A partial read on `Err` discards the bytes (the next
    /// call clears before reading), so each call observes a clean buffer as if freshly allocated.
    pub(crate) fn read_next(&mut self) -> io::Result<Option<WireLine<'static>>> {
        self.line_buf.clear();
        let read = self.reader.read_line(&mut self.line_buf)?;
        if read == 0 {
            return Ok(None);
        }
        self.line_buf
            .trim_end_matches('\n')
            .parse()
            .map(Some)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
}

#[cfg(test)]
mod tests {
    use super::open_watch;
    use crate::ipc::client::connect::Verb;
    use crate::ipc::client::{tail, wait};
    use serde_json::{Value, json};
    use specter_config::{ClientArgs, ColorWhen, OutputFormat, TailArgs, WaitArgs, WaitKind};
    use specter_core::DiagnosticTag;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::path::Path;
    use std::thread::JoinHandle;

    /// A daemon standing in at `socket` for `clients` connections in turn, each closed once its
    /// request is read and answered an ack that names no watch. Hands back the requests.
    fn stand_in(socket: &Path, clients: usize) -> JoinHandle<Vec<Value>> {
        let listener = UnixListener::bind(socket).expect("bind the stand-in daemon");
        std::thread::spawn(move || {
            (0..clients)
                .map(|_| {
                    let (stream, _) = listener.accept().expect("accept the client");
                    let mut reader = BufReader::new(stream);
                    let mut request = String::new();
                    reader.read_line(&mut request).expect("read the subscribe");
                    reader
                        .get_mut()
                        .write_all(b"{\"kind\":\"subscribe_ack\",\"id\":null}\n")
                        .expect("write the ack");
                    serde_json::from_str(&request).expect("a request is JSON")
                })
                .collect()
        })
    }

    /// A named subscribe whose ack names no watch fails at the handshake: a wait holding no target
    /// would read past its watch's own detach to the timeout.
    #[test]
    fn open_watch_refuses_an_ack_that_names_no_watch() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let socket = dir.path().join("specter.sock");
        let daemon = stand_in(&socket, 1);
        let client = ClientArgs { socket: Some(socket), color: ColorWhen::Never };
        assert!(open_watch(Verb::new(&client, "wait"), "logs".into(), Vec::new()).is_err());
        daemon.join().expect("the stand-in daemon answered");
    }

    /// Each streaming verb subscribes under the tags it takes, which the daemon selects its stream
    /// by: `tail` those its `--filter`s name, `wait` those its `--kind` returns at.
    #[test]
    fn each_verb_subscribes_under_the_tags_it_takes() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let socket = dir.path().join("specter.sock");
        let daemon = stand_in(&socket, 2);
        let client = || ClientArgs { socket: Some(socket.clone()), color: ColorWhen::Never };
        let filter = vec![DiagnosticTag::WatchFired, DiagnosticTag::RunFailed];
        let _ = tail::run(&TailArgs { client: client(), filter, output: OutputFormat::Json });
        let kind = WaitKind::Fire;
        let _ = wait::run(&WaitArgs { name: "logs".into(), client: client(), kind, timeout: None });
        let requests = daemon.join().expect("the stand-in daemon answered");
        assert_eq!(
            requests.iter().map(|request| &request["tags"]).collect::<Vec<_>>(),
            [&json!(["watch_fired", "run_failed"]), &json!(["watch_fired", "watch_detached"])],
        );
    }
}
