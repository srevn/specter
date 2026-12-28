//! The stream of lines a verb reads: `specter tail`'s, under the tags its `--filter`s name, and
//! `specter wait`'s, one watch's, under the tags of the lines that may end it. A verb opens it
//! ([`open`]), says how long a read of it may wait ([`Subscription::set_read_timeout`]: `tail` for
//! good, `wait` for what is left of its `--timeout`), and reads it a line at a time
//! ([`Subscription::read_next`]).

use compact_str::CompactString;
use specter_core::DiagnosticTag;
use std::io::{self, BufRead, BufReader};
use std::os::unix::net::UnixStream;
use std::process::ExitCode;
use std::time::Duration;

use crate::ipc::client::connect::Verb;
use crate::ipc::protocol::{ResponsePayload, WireRequest};
use crate::ipc::wire::WireLine;

/// A subscription the daemon has answered. Its drop closes the connection, which ends it: no verb
/// does.
pub(crate) struct Subscription {
    /// The answer came through it, and lines of the stream may stand read in it.
    reader: BufReader<UnixStream>,
    /// The line being read, its allocation kept from one to the next.
    line_buf: String,
}

/// Open the stream of the lines about the watch `name`, or of every line where it names none, under
/// `tags`, or under every tag where there are none. A subscribe that fails, or that the daemon
/// refuses, fails `verb`.
///
/// The daemon looks the name up as it subscribes the connection, so a `disable` either lands before
/// that, answered `ErrorCode::Disabled`, or after, said as `WatchDetached` on the stream.
pub(crate) fn open(
    verb: Verb<'_>, name: Option<CompactString>, tags: Vec<DiagnosticTag>,
) -> Result<Subscription, ExitCode> {
    let (response, reader) = verb.ask(&WireRequest::Subscribe { name, tags })?;
    match response {
        ResponsePayload::Ok => Ok(Subscription { reader, line_buf: String::new() }),
        other => Err(verb.fail_response(other)),
    }
}

impl Subscription {
    /// How long a read of the stream waits; for good, under `None`. What has come of a line as the
    /// time runs out is lost ([`Self::read_next`]), so a verb that meets its deadline reads no
    /// further.
    ///
    /// Fails on macOS once the daemon has closed the connection, though lines may stand to be read:
    /// xnu takes no option on such a socket (`bsd/kern/uipc_socket.c` `sosetoptlock`).
    pub(crate) fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        self.reader.get_mut().set_read_timeout(timeout)
    }

    /// The next line; `None` once the daemon has closed the connection, as its stop does.
    ///
    /// Fails with `InvalidData` on a line that is none, past which the next can be read, and as the
    /// read does on anything else, a deadline's `WouldBlock` or `TimedOut` among them: what had come
    /// of the line then is dropped as the next call begins.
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
    use crate::ipc::client::{tail, wait};
    use crate::ipc::framing::encode_line;
    use crate::ipc::protocol::ResponsePayload;
    use crate::ipc::wire::{WireLine, WireTime};
    use serde_json::{Value, json};
    use specter_config::{ClientArgs, ColorWhen, OutputFormat, TailArgs, WaitArgs, WaitKind};
    use specter_core::testkit::line;
    use specter_core::{Diagnostic, DiagnosticTag};
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::Shutdown;
    use std::num::NonZeroU32;
    use std::os::unix::net::UnixListener;
    use std::path::Path;
    use std::process::ExitCode;
    use std::thread::JoinHandle;
    use std::time::{Duration, UNIX_EPOCH};

    /// A daemon standing in at `socket` for `clients` connections in turn, each sent in one write
    /// the answer to its subscribe and a fire of `logs`, all there is of its stream. Hands back the
    /// requests.
    fn stand_in(socket: &Path, clients: usize) -> JoinHandle<Vec<Value>> {
        let listener = UnixListener::bind(socket).expect("bind the stand-in daemon");
        let fired = line("logs", Diagnostic::WatchFired { count: NonZeroU32::MIN, forced: None });
        let mut sent = encode_line(&ResponsePayload::Ok);
        sent.extend(encode_line(&WireLine::new(WireTime::from(UNIX_EPOCH), &fired)));
        std::thread::spawn(move || {
            (0..clients)
                .map(|_| {
                    let (stream, _) = listener.accept().expect("accept the client");
                    let mut reader = BufReader::new(stream);
                    let mut request = String::new();
                    reader.read_line(&mut request).expect("read the subscribe");
                    reader.get_mut().write_all(&sent).expect("write the answer and the fire");
                    // The stream ends here, and the connection once its client has closed it, as a
                    // `wait` may have by now: on macOS a client sets no read timeout on one its
                    // daemon has closed.
                    let _ = reader.get_mut().shutdown(Shutdown::Write);
                    let _ = reader.read_to_end(&mut Vec::new());
                    serde_json::from_str(&request).expect("a request is JSON")
                })
                .collect()
        })
    }

    /// Each streaming verb subscribes under the tags it takes, which the daemon selects its stream
    /// by: `tail` those its `--filter`s name, `wait` those of the lines that may end it. And each
    /// reads the line that came with its answer, for a `wait` returns at it.
    #[test]
    fn each_verb_subscribes_under_the_tags_it_takes_and_reads_what_came_with_the_answer() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let socket = dir.path().join("specter.sock");
        let daemon = stand_in(&socket, 2);
        let client = || ClientArgs { socket: Some(socket.clone()), color: ColorWhen::Never };
        let filter = vec![DiagnosticTag::WatchFired, DiagnosticTag::RunFailed];
        let tailed = tail::run(&TailArgs { client: client(), filter, output: OutputFormat::Json });
        let (name, kind) = ("logs".into(), WaitKind::Fire);
        let waited = wait::run(&WaitArgs { name, client: client(), kind, timeout: None });
        let requests = daemon.join().expect("the stand-in daemon answered");
        assert_eq!(
            requests.iter().map(|request| &request["tags"]).collect::<Vec<_>>(),
            [&json!(["watch_fired", "run_failed"]), &json!(["watch_fired", "watch_detached"])],
        );
        assert_eq!(
            [tailed, waited],
            [ExitCode::SUCCESS; 2],
            "at the stream's end, and at the fire"
        );
    }

    /// A wait that no line ends exits by what does: `1` as its stream ends, and `124` at a deadline
    /// that has passed, whatever is still to be read.
    #[test]
    fn a_wait_no_line_ends_exits_by_what_does() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let socket = dir.path().join("specter.sock");
        let daemon = stand_in(&socket, 2);
        let waited = [None, Some(Duration::ZERO)].map(|timeout| {
            let client = ClientArgs { socket: Some(socket.clone()), color: ColorWhen::Never };
            wait::run(&WaitArgs { name: "logs".into(), client, kind: WaitKind::Detach, timeout })
        });
        daemon.join().expect("the stand-in daemon answered");
        assert_eq!(waited, [1, 124].map(ExitCode::from));
    }
}
