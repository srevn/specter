//! The stream of lines a verb reads: `specter tail`'s, under the tags its `--filter`s name, and
//! `specter wait`'s, one watch's, under the tags of the lines that may end it. A verb opens it
//! ([`open`]), and reads it a line at a time, each waited for as long as the verb has
//! ([`Subscription::read_next`]): `tail` for good, `wait` until its `--timeout` is over.

use compact_str::CompactString;
use specter_core::DiagnosticTag;
use std::io;
use std::process::ExitCode;
use std::time::Instant;

use crate::ipc::client::connect::{Conn, Verb};
use crate::ipc::protocol::{ResponsePayload, WireRequest};
use crate::ipc::wire::WireLine;

/// A subscription the daemon has answered. Its drop closes the connection, which ends it: no verb
/// does.
pub(crate) struct Subscription(Conn);

/// Open the stream of the lines about the watch `name`, or of every line where it names none, under
/// `tags`, or under every tag where there are none. A subscribe that fails, or that the daemon
/// refuses, fails `verb`.
///
/// The daemon looks the name up as it subscribes the connection, so a `disable` either lands before
/// that, answered `ErrorCode::Disabled`, or after, said as `WatchDetached` on the stream.
pub(crate) fn open(
    verb: Verb<'_>, name: Option<CompactString>, tags: Vec<DiagnosticTag>,
) -> Result<Subscription, ExitCode> {
    let (response, conn) = verb.ask(&WireRequest::Subscribe { name, tags })?;
    match response {
        ResponsePayload::Ok => Ok(Subscription(conn)),
        other => Err(verb.fail_response(other)),
    }
}

impl Subscription {
    /// The next line; `None` at the stream's end, which the daemon's stop is. It is waited for, and
    /// fails, as [`Conn::read_line`] has it.
    pub(crate) fn read_next(
        &mut self, until: Option<Instant>,
    ) -> io::Result<Option<WireLine<'static>>> {
        self.0.read_line(until, str::parse)
    }
}
