//! One client's connection ([`Conn`]): what the client has sent, what is queued for it, and what
//! the connection waits for.
//!
//! What the client sends is read as it comes, and one request at a time is taken of it, once nothing
//! stands queued ([`Conn::take_request`]); what is queued for the client is written as it has room
//! ([`Conn::flush`]). So no response is refused, for its length or for what stands before it; a line
//! of a stream alone may be lost, and it is counted ([`Conn::push_line`]).
//!
//! What a connection waits for is worked out from what it holds, and kept nowhere
//! ([`Conn::waits_for`]): more of its client's asking, until that has ended; room, while bytes are
//! queued. Where it waits for neither and no request is due, it is over.

use crate::ipc::framing::{MAX_REQUEST_BYTES, encode_line};
use crate::ipc::protocol::ResponsePayload;
use crate::ipc::wire::{WireLine, WireTime};
use mio::net::UnixStream;
use mio::{Interest, Registry, Token};
use specter_core::{Diagnostic, DiagnosticTag, WatchName};
use std::cell::OnceCell;
use std::collections::VecDeque;
use std::io::{self, Read, Write};

/// The most bytes that may stand queued for a client as a line of its stream joins them: past it
/// the line is missed ([`Conn::push_line`]). A response is held to no such bound.
const WRITE_QUEUE_HIGH_WATER: usize = 256 * 1024;

/// What a subscription takes of the stream: the lines about the watch it names, and about each match
/// of it, or every line where it names none; under the tags it names, or under every tag where it
/// names none.
///
/// It goes by the name alone, whichever watch has it: past an edit that replaces the watch, or a
/// `disable` and an `enable`, the stream has the next one's lines.
#[derive(Debug)]
pub(super) struct StreamFilter {
    pub(super) watch: Option<WatchName>,
    pub(super) tags: Vec<DiagnosticTag>,
}

impl StreamFilter {
    /// Whether the stream takes `diagnostic`'s line.
    fn accepts(&self, diagnostic: &Diagnostic) -> bool {
        (self.tags.is_empty() || self.tags.contains(&diagnostic.tag()))
            && self.watch.as_ref().is_none_or(|asked| {
                diagnostic
                    .watch()
                    .is_some_and(|about| about.name == *asked || *asked == *about.name.block())
            })
    }
}

/// One client's connection, in [`super::hub::Hub`]'s map from its accept to its end.
pub(super) struct Conn {
    /// The accepted stream, which mio's accept made non-blocking.
    stream: UnixStream,
    /// What the client has sent and nothing has taken yet: a request a line, the last as far as it
    /// has come.
    read_queue: Vec<u8>,
    /// Whether the client's input has ended: it asks no more.
    read_closed: bool,
    /// What is queued for the client: a response, or its stream's lines.
    write_queue: VecDeque<u8>,
    /// What the client has subscribed to, where it has ([`Self::subscribe`]).
    subscription: Option<Subscription>,
}

/// A client's subscription: it is sent the lines `filter` takes, beside the responses to what it
/// asks.
struct Subscription {
    filter: StreamFilter,
    /// The lines its stream has lost and not told of, for the marker that tells of them
    /// ([`WireLine::missed`]). Written by [`Conn::push_line`] alone.
    missed: MissedWindow,
}

/// The lines a stream has lost since it was last told of any: none, or how many and since when.
#[derive(Debug, Eq, PartialEq)]
enum MissedWindow {
    Closed,
    Open {
        /// How many lines, held at `u32::MAX` past it.
        count: u32,
        /// The time of the first of them, which the marker carries: a reader is told when the loss
        /// began, and not when there was room to say so.
        since: WireTime,
    },
}

impl MissedWindow {
    /// Count one more line lost, said at `at`.
    fn record_drop(&mut self, at: &WireTime) {
        match self {
            Self::Closed => *self = Self::Open { count: 1, since: at.clone() },
            Self::Open { count, .. } => *count = count.saturating_add(1),
        }
    }
}

impl Conn {
    /// A connection over an accepted `stream`, registered as `token` for its client's first request.
    pub(super) fn new(
        mut stream: UnixStream, token: Token, registry: &Registry,
    ) -> io::Result<Self> {
        registry.register(&mut stream, token, Interest::READABLE)?;
        Ok(Self {
            stream,
            read_queue: Vec::new(),
            read_closed: false,
            write_queue: VecDeque::new(),
            subscription: None,
        })
    }

    /// Read what the client has sent, as far as [`MAX_REQUEST_BYTES`] of it may stand untaken. A
    /// read that fails is its input's end: the write that follows says whether anybody is left.
    fn read(&mut self) {
        let limit = MAX_REQUEST_BYTES - self.read_queue.len();
        let read = (&self.stream).take(limit as u64).read_to_end(&mut self.read_queue);
        self.read_closed = match read {
            // The end of the input, unless `limit` ended the read.
            Ok(count) => count < limit,
            // What came before the socket ran dry stands in the queue.
            Err(error) => error.kind() != io::ErrorKind::WouldBlock,
        };
    }

    /// Write what is queued, as far as the client takes it at once. An error says that nobody is
    /// left to take it.
    fn write(&mut self) -> io::Result<()> {
        while !self.write_queue.is_empty() {
            match (&self.stream).write(self.write_queue.as_slices().0) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(count) => {
                    self.write_queue.drain(..count);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// The request that is due, its newline with it, which a client's last may lack: the first that
    /// stands read, once it has come whole and nothing stands queued before it.
    fn due_request(&self) -> Option<&[u8]> {
        if !self.write_queue.is_empty() {
            return None;
        }
        let line = self.read_queue.split_inclusive(|&byte| byte == b'\n').next()?;
        (line.ends_with(b"\n") || self.read_closed).then_some(line)
    }

    /// Whether a request is due, for the next tick to take: no wake will announce it.
    pub(super) fn is_due(&self) -> bool {
        self.due_request().is_some()
    }

    /// The client's next request, its newline off, where one is due ([`Self::due_request`]). What
    /// the client sends is read whether one is or not: one that writes a batch before it reads any
    /// answer would else block for good, once each side's socket is full.
    pub(super) fn take_request(&mut self) -> Option<Vec<u8>> {
        self.read();
        let len = self.due_request()?.len();
        let mut request: Vec<u8> = self.read_queue.drain(..len).collect();
        request.pop_if(|&mut byte| byte == b'\n');
        Some(request)
    }

    /// What the connection waits for: more of its client's asking, until that has ended or as much
    /// of it stands untaken as may; room, while anything is queued.
    fn waits_for(&self) -> Option<Interest> {
        let more = (!self.read_closed && self.read_queue.len() < MAX_REQUEST_BYTES)
            .then_some(Interest::READABLE);
        let room = (!self.write_queue.is_empty()).then_some(Interest::WRITABLE);
        [more, room].into_iter().flatten().reduce(Interest::add)
    }

    /// Write what is queued ([`Self::write`]), then have the poll wake the connection for what it
    /// waits for from here, and for what of that is there already: every kernel looks as it registers
    /// (Linux `fs/eventpoll.c ep_modify`, xnu `bsd/kern/kern_event.c kevent_register`, FreeBSD
    /// `sys/kern/kern_event.c kqueue_register`). So an edge that a tick met and did not follow up
    /// is raised again, and none has to be remembered.
    ///
    /// An error is the connection's end: its client is gone, or it is over, for it waits for nothing
    /// and no request is due. That is `UnexpectedEof` where its client has asked its last,
    /// `InvalidData` where what stands read is longer than a request may be.
    pub(super) fn flush(&mut self, token: Token, registry: &Registry) -> io::Result<()> {
        self.write()?;
        match self.waits_for() {
            Some(interest) => registry.reregister(&mut self.stream, token, interest),
            None if self.is_due() => Ok(()),
            None if self.read_closed => Err(io::ErrorKind::UnexpectedEof.into()),
            None => Err(io::ErrorKind::InvalidData.into()),
        }
    }

    /// Take it out of the poll, as mio asks before a source is dropped.
    pub(super) fn deregister(&mut self, registry: &Registry) {
        let _ = registry.deregister(&mut self.stream);
    }

    /// Queue `response`, whatever its length.
    pub(super) fn respond(&mut self, response: &ResponsePayload) {
        self.write_queue.extend(encode_line(response));
    }

    /// Subscribe the client to the lines `filter` takes. A connection subscribes once: a second
    /// subscribe is handed its filter back, and the first stands, the count of what it has missed
    /// with it.
    pub(super) fn subscribe(&mut self, filter: StreamFilter) -> Result<(), StreamFilter> {
        if self.is_subscribed() {
            return Err(filter);
        }
        self.subscription = Some(Subscription { filter, missed: MissedWindow::Closed });
        Ok(())
    }

    /// Whether the client has subscribed.
    pub(super) const fn is_subscribed(&self) -> bool {
        self.subscription.is_some()
    }

    /// Queue `line` where the client's subscription takes it and it fits, behind a marker for the
    /// lines missed before it; count it missed where the two do not fit ([`WRITE_QUEUE_HIGH_WATER`]).
    /// `bytes` is the line's encoding, made by the first connection that takes the line and read by
    /// the rest: a line none takes is never encoded.
    pub(super) fn push_line(&mut self, line: &WireLine<'_>, bytes: &OnceCell<Vec<u8>>) {
        let Some(Subscription { filter, missed }) = &mut self.subscription else {
            return;
        };
        // A marker is no line of the fan-out's: each connection writes its own, from its window.
        if !line.body().diagnostic().is_some_and(|diagnostic| filter.accepts(diagnostic)) {
            return;
        }
        let bytes = bytes.get_or_init(|| encode_line(line));
        let marker = match missed {
            MissedWindow::Open { count, since } => {
                encode_line(&WireLine::missed(since.clone(), *count))
            }
            MissedWindow::Closed => Vec::new(),
        };
        if self.write_queue.len() + marker.len() + bytes.len() > WRITE_QUEUE_HIGH_WATER {
            missed.record_drop(line.at());
            return;
        }
        *missed = MissedWindow::Closed;
        self.write_queue.extend(marker);
        self.write_queue.extend(bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mio::Poll;
    use specter_core::WatchRef;
    use specter_core::testkit::{key, watch_name};
    use std::net::Shutdown;
    use std::time::{Duration, SystemTime};

    /// The time `secs` past the epoch, as a line carries it.
    fn at(secs: u64) -> WireTime {
        WireTime::from(SystemTime::UNIX_EPOCH + Duration::from_secs(secs))
    }

    /// The token each fixture's connection is registered as.
    const TOKEN: Token = Token(0x100);

    /// A connection waiting for its client's first request, its client's end of the socket, which
    /// blocks no more than the connection's does, and the poll it is registered in.
    fn fresh_conn() -> (Conn, UnixStream, Poll) {
        let poll = Poll::new().expect("a poll");
        let (stream, client) = UnixStream::pair().expect("a pair of sockets");
        let conn = Conn::new(stream, TOKEN, poll.registry()).expect("the stream registers");
        (conn, client, poll)
    }

    /// A rebind's line about the watch `name`: the one line that carries a watch's reference alone.
    fn rebound(name: &str) -> Diagnostic {
        let watch = WatchRef { id: key(1), name: watch_name(name), minted_by: None };
        Diagnostic::WatchRebound { watch }
    }

    /// A connection whose client subscribed to the lines `filter` takes, and the client's end.
    fn subscribed(filter: StreamFilter) -> (Conn, UnixStream) {
        let (mut conn, client, _) = fresh_conn();
        conn.subscribe(filter).expect("its first subscribe");
        (conn, client)
    }

    /// The bytes `conn` has queued.
    fn queued(conn: &Conn) -> Vec<u8> {
        conn.write_queue.iter().copied().collect()
    }

    /// What a subscription with no selection takes: every line.
    const EVERY_LINE: StreamFilter = StreamFilter { watch: None, tags: Vec::new() };

    /// The missed window of `conn`, whose client has subscribed.
    fn window(conn: &Conn) -> &MissedWindow {
        &conn.subscription.as_ref().expect("a subscription").missed
    }

    /// What a connection waits for, by what it holds and whatever brought it there: more of its
    /// client's asking, until that has ended or as much of it stands untaken as may; room, while
    /// anything is queued. One that waits for neither is due, or over: its client has asked its last,
    /// or has sent a line longer than a request may be.
    #[test]
    fn a_connection_that_waits_for_neither_more_nor_room_is_due_or_over() {
        const MORE: Option<Interest> = Some(Interest::READABLE);
        const ROOM: Option<Interest> = Some(Interest::WRITABLE);
        const BOTH: Option<Interest> = Some(Interest::READABLE.add(Interest::WRITABLE));
        // More than any socket holds: some of it stays queued past a write.
        const UNREAD: usize = 1 << 20;
        let line = |len: usize| [vec![b'x'; len - 1], vec![b'\n']].concat();
        let too_long = vec![b'x'; MAX_REQUEST_BYTES];

        let (mut conn, _client, poll) = fresh_conn();
        for (closed, read, queued, waits_for, due, end) in [
            // Its client may ask on.
            (false, Vec::new(), 0, MORE, false, None),
            (false, b"a".to_vec(), 0, MORE, false, None),
            (false, line(2), 0, MORE, true, None),
            (false, line(2), UNREAD, BOTH, false, None),
            (false, line(MAX_REQUEST_BYTES), 0, None, true, None),
            (false, line(MAX_REQUEST_BYTES), UNREAD, ROOM, false, None),
            (false, too_long.clone(), 0, None, false, Some(io::ErrorKind::InvalidData)),
            (false, too_long, UNREAD, ROOM, false, None),
            // Its client asks no more.
            (true, Vec::new(), UNREAD, ROOM, false, None),
            (true, line(2), UNREAD, ROOM, false, None),
            (true, line(2), 0, None, true, None),
            (true, b"a".to_vec(), 0, None, true, None),
            (true, Vec::new(), 0, None, false, Some(io::ErrorKind::UnexpectedEof)),
        ] {
            let row = format!("closed: {closed}, {} bytes read, {queued} queued", read.len());
            conn.read_closed = closed;
            conn.read_queue = read;
            conn.write_queue = vec![b'x'; queued].into();
            assert_eq!((conn.waits_for(), conn.is_due()), (waits_for, due), "{row}");
            let flushed = conn.flush(TOKEN, poll.registry());
            assert_eq!(flushed.err().map(|error| error.kind()), end, "{row}");
        }
    }

    /// A client's requests are taken one at a time, whole however they come: in halves, several in
    /// one write, the last with no newline. None is taken over a response its client has yet to read,
    /// and what the client sends meanwhile is read all the same.
    #[test]
    fn requests_are_taken_in_turn_each_once_the_response_before_it_is_written() {
        let (mut conn, mut client, _poll) = fresh_conn();
        let taken = |conn: &mut Conn| {
            conn.take_request().map(|request| String::from_utf8(request).unwrap())
        };

        client.write_all(b"fir").unwrap();
        assert_eq!(taken(&mut conn), None, "half of it has come");
        client.write_all(b"st\nsecond\nla").unwrap();
        assert_eq!(taken(&mut conn).as_deref(), Some("first"));

        // More than any socket holds.
        conn.write_queue.extend(std::iter::repeat_n(b'x', 1 << 20));
        assert_eq!(taken(&mut conn), None, "the response before it waits to be read");
        client.write_all(b"st").unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        assert_eq!(taken(&mut conn), None);
        assert_eq!((conn.read_queue.as_slice(), conn.read_closed), (&b"second\nlast"[..], true));

        let mut response = Vec::new();
        while response.len() < 1 << 20 {
            let _ = client.read_to_end(&mut response);
            conn.write().unwrap();
        }
        assert_eq!(taken(&mut conn).as_deref(), Some("second"));
        assert_eq!(taken(&mut conn).as_deref(), Some("last"));
        assert_eq!(taken(&mut conn), None);
    }

    /// Of what its client sends no more is read ahead than a request may be long, however much more
    /// waits.
    #[test]
    fn a_client_is_read_ahead_as_far_as_a_request_may_be_long() {
        let (mut conn, mut client, _poll) = fresh_conn();
        let mut sent = 0;
        while let Ok(count) = client.write(&[b'x'; 1024]) {
            sent += count;
            conn.read();
        }
        assert!(sent > MAX_REQUEST_BYTES, "the socket fills behind what was read: {sent}");
        assert_eq!((conn.read_queue.len(), conn.read_closed), (MAX_REQUEST_BYTES, false));
    }

    /// A second subscribe is handed its filter back, and leaves the first as it stands: what the
    /// stream takes, and the count of what it has missed.
    #[test]
    fn a_second_subscribe_leaves_the_first_as_it_stands() {
        let (mut conn, _client) = subscribed(EVERY_LINE);
        conn.write_queue.extend(std::iter::repeat_n(b'x', WRITE_QUEUE_HIGH_WATER));
        conn.push_line(&WireLine::new(at(100), &Diagnostic::SensorOverflow), &OnceCell::new());

        let second = StreamFilter { watch: Some(watch_name("build")), tags: Vec::new() };
        let refused = conn.subscribe(second).expect_err("a connection subscribes once");

        assert_eq!(refused.watch, Some(watch_name("build")), "handed back");
        conn.push_line(&WireLine::new(at(200), &Diagnostic::SensorOverflow), &OnceCell::new());
        assert_eq!(*window(&conn), MissedWindow::Open { count: 2, since: at(100) });
    }

    /// `push_line` skips a line where the client has not subscribed.
    #[test]
    fn push_line_skips_without_a_subscription() {
        let (mut conn, _client, _poll) = fresh_conn();
        conn.push_line(&WireLine::new(at(0), &Diagnostic::SensorOverflow), &OnceCell::new());
        assert!(conn.write_queue.is_empty());
    }

    /// A stream takes the lines about the watch it names, and about each match of it: one that names
    /// a match that match's alone, and one that names none every line, those about no watch among
    /// them. A line it skips is no drop, and one no connection takes is never encoded.
    #[test]
    fn push_line_takes_what_is_about_the_name_asked_for_or_a_match_of_it() {
        let [logs, a, other, config] =
            ["logs", "logs@/srv/a", "logs2@/srv/a", "@config"].map(rebound);
        let lines = [logs, a, other, config, Diagnostic::SensorOverflow];
        for (asked, takes) in [
            (None, [true, true, true, true, true]),
            (Some("logs"), [true, true, false, false, false]),
            (Some("logs@/srv/a"), [false, true, false, false, false]),
            (Some("logs2"), [false, false, true, false, false]),
        ] {
            for (diagnostic, taken) in lines.iter().zip(takes) {
                let filter = StreamFilter { watch: asked.map(watch_name), tags: Vec::new() };
                let (mut conn, _client) = subscribed(filter);
                let (line, bytes) = (WireLine::new(at(0), diagnostic), OnceCell::new());
                conn.push_line(&line, &bytes);
                let sent = if taken { encode_line(&line) } else { Vec::new() };
                assert_eq!(queued(&conn), sent, "{asked:?}: {diagnostic:?}");
                assert_eq!(bytes.get().is_some(), taken, "{asked:?}: {diagnostic:?}");
                assert_eq!(*window(&conn), MissedWindow::Closed, "a skip is no drop");
            }
        }
    }

    /// A conn filtered on a tag takes a line under it, and skips a line under another.
    #[test]
    fn push_line_filtered_on_a_tag_takes_its_lines_alone() {
        let (mut conn, _client) =
            subscribed(StreamFilter { watch: None, tags: vec![DiagnosticTag::WatchRebound] });
        let rebound = rebound("build");
        let line = WireLine::new(at(0), &rebound);
        conn.push_line(&line, &OnceCell::new());
        conn.push_line(&WireLine::new(at(0), &Diagnostic::SensorOverflow), &OnceCell::new());
        assert_eq!(queued(&conn), encode_line(&line), "the line under the tag alone is queued");
    }

    /// Happy path: a subscription to every line, its queue under the capacity cap, queues the line's
    /// bytes verbatim.
    #[test]
    fn push_line_pushes_on_an_unfiltered_subscription() {
        let (mut conn, _client) = subscribed(EVERY_LINE);
        let line = WireLine::new(at(0), &Diagnostic::SensorOverflow);
        conn.push_line(&line, &OnceCell::new());
        assert_eq!(queued(&conn), encode_line(&line));
    }

    /// Capacity gate: a line whose projected queue length crosses [`WRITE_QUEUE_HIGH_WATER`] drops,
    /// opening the missed window at its time. No bytes leak into the queue.
    #[test]
    fn push_line_drops_and_bumps_missed_on_capacity_overflow() {
        let (mut conn, _client) = subscribed(EVERY_LINE);
        // So near its high water that a line passes it.
        conn.write_queue.extend(std::iter::repeat_n(b'x', WRITE_QUEUE_HIGH_WATER - 10));
        let queue_len_before = conn.write_queue.len();

        conn.push_line(&WireLine::new(at(0), &Diagnostic::SensorOverflow), &OnceCell::new());
        assert_eq!(conn.write_queue.len(), queue_len_before, "queue untouched");
        assert_eq!(*window(&conn), MissedWindow::Open { count: 1, since: at(0) });
    }

    /// First-drop time is captured at the `0 → 1` transition of `missed`. Subsequent drops in the
    /// same window do NOT re-capture, so the marker carries the start-of-window timestamp (operators
    /// see when drops began, not when the system got around to mentioning them).
    #[test]
    fn push_line_keeps_since_across_subsequent_drops() {
        let (mut conn, _client) = subscribed(EVERY_LINE);
        conn.write_queue.extend(std::iter::repeat_n(b'x', WRITE_QUEUE_HIGH_WATER - 5));

        for secs in [100, 200, 301] {
            conn.push_line(&WireLine::new(at(secs), &Diagnostic::SensorOverflow), &OnceCell::new());
        }
        assert_eq!(
            *window(&conn),
            MissedWindow::Open { count: 3, since: at(100) },
            "open window pins count to 3 and since to the 0→1 transition's at",
        );
    }

    /// Causal ordering: when a missed window is open and a fresh line fits, the marker line is queued
    /// BEFORE the line's bytes so operators see "lost N events" preceding the next reachable line
    /// on the wire.
    #[test]
    fn push_line_flushes_missed_marker_before_diagnostic_in_causal_order() {
        let (mut conn, _client) = subscribed(EVERY_LINE);
        // Drive one drop to open a missed window.
        conn.write_queue.extend(std::iter::repeat_n(b'x', WRITE_QUEUE_HIGH_WATER - 5));
        conn.push_line(&WireLine::new(at(100), &Diagnostic::SensorOverflow), &OnceCell::new());

        // Drain to simulate the wire making room.
        conn.write_queue.clear();

        // Push a line that fits — AND the marker must precede it.
        conn.push_line(&WireLine::new(at(200), &Diagnostic::SensorOverflow), &OnceCell::new());
        let queued = queued(&conn);
        let lines: Vec<&[u8]> = queued.split(|&b| b == b'\n').filter(|l| !l.is_empty()).collect();
        assert_eq!(lines.len(), 2, "marker then line");
        let first_value: serde_json::Value =
            serde_json::from_slice(lines[0]).expect("marker is valid JSON");
        assert_eq!(first_value["diag"], "_missed");
        let second_value: serde_json::Value =
            serde_json::from_slice(lines[1]).expect("line is valid JSON");
        assert_eq!(second_value["diag"], "sensor_overflow");
    }

    /// Wire-level pin for the marker's `at`: it is the first dropped line's, not the flush's.
    /// Operators reading a `_missed` marker see when drops began, not when the system got around to
    /// mentioning them.
    #[test]
    fn push_line_marker_carries_since_not_the_flush_time() {
        let (mut conn, _client) = subscribed(EVERY_LINE);
        conn.write_queue.extend(std::iter::repeat_n(b'x', WRITE_QUEUE_HIGH_WATER - 5));
        conn.push_line(&WireLine::new(at(100), &Diagnostic::SensorOverflow), &OnceCell::new());

        conn.write_queue.clear();

        conn.push_line(&WireLine::new(at(500), &Diagnostic::SensorOverflow), &OnceCell::new());

        let queued = queued(&conn);
        let marker_line: &[u8] =
            queued.split(|&b| b == b'\n').find(|l| !l.is_empty()).expect("marker first");
        let marker: serde_json::Value = serde_json::from_slice(marker_line).expect("marker JSON");
        // The drop is epoch + 100 s; the flush instant (epoch + 500 s) would read `00:08:20`.
        assert_eq!(
            marker["at"].as_str().expect("at is a string"),
            "1970-01-01T00:01:40Z",
            "marker carries first-drop time, not flush time",
        );
    }

    /// Combined-capacity check: where the marker and the line each fit alone and not together, the
    /// line drops without pushing the marker. `missed` re-accumulates; the marker tries again on
    /// the next push.
    #[test]
    fn push_line_drops_when_marker_plus_diagnostic_does_not_fit() {
        let (mut conn, _client) = subscribed(EVERY_LINE);
        // Drive one drop to open the marker window.
        conn.write_queue.extend(std::iter::repeat_n(b'x', WRITE_QUEUE_HIGH_WATER - 5));
        conn.push_line(&WireLine::new(at(100), &Diagnostic::SensorOverflow), &OnceCell::new());

        // Room for the marker or for the line, and not for both.
        let line = WireLine::new(at(200), &Diagnostic::SensorOverflow);
        let room = encode_line(&WireLine::missed(at(100), 1)).len() + encode_line(&line).len() - 1;
        conn.write_queue.clear();
        conn.write_queue.extend(std::iter::repeat_n(b'x', WRITE_QUEUE_HIGH_WATER - room));
        conn.push_line(&line, &OnceCell::new());
        assert_eq!(
            conn.write_queue.len(),
            WRITE_QUEUE_HIGH_WATER - room,
            "no bytes pushed when combined overflows",
        );
        assert_eq!(
            *window(&conn),
            MissedWindow::Open { count: 2, since: at(100) },
            "open window count re-accumulates on combined-overflow; \
             since sticks to the original 0→1 capture",
        );
    }

    /// A successful marker flush closes the window.
    #[test]
    fn push_line_closes_the_window_on_flush() {
        let (mut conn, _client) = subscribed(EVERY_LINE);
        conn.write_queue.extend(std::iter::repeat_n(b'x', WRITE_QUEUE_HIGH_WATER - 5));
        conn.push_line(&WireLine::new(at(100), &Diagnostic::SensorOverflow), &OnceCell::new());

        conn.write_queue.clear();

        conn.push_line(&WireLine::new(at(200), &Diagnostic::SensorOverflow), &OnceCell::new());
        assert_eq!(
            *window(&conn),
            MissedWindow::Closed,
            "window resets to Closed on the flush edge"
        );
    }
}
