//! One client's connection ([`ConnState`]): what the client has sent, what is queued for it, and
//! what the connection waits for.
//!
//! What the client sends is read as it comes, and what is queued for it is written as it has room.
//! Between the two one request at a time is taken, once nothing stands queued
//! ([`ConnState::take_request`]). So no response is refused, for its length or for what stands before
//! it; a line of a stream alone may be lost, and it is counted ([`ConnState::push_line`]).
//!
//! What a connection waits for is worked out from what it holds, and kept nowhere
//! ([`ConnState::waits_for`]): more of its client's asking, until that has ended; room, while bytes
//! are queued. Where it waits for neither and no request stands read, it is over
//! ([`ConnState::wait`]).

use crate::ipc::framing::{MAX_LINE_BYTES, encode_line};
use crate::ipc::protocol::ResponsePayload;
use crate::ipc::wire::{WireLine, WireTime};
use mio::net::UnixStream;
use mio::{Interest, Registry, Token};
use specter_core::{Diagnostic, DiagnosticTag, WatchId};
use std::cell::OnceCell;
use std::collections::VecDeque;
use std::io::{self, Read, Write};

/// The most bytes that may stand queued for a client as a line of its stream joins them: past it
/// the line is missed ([`ConnState::push_line`]). A response is held to no such bound.
const WRITE_QUEUE_HIGH_WATER: usize = 256 * 1024;

/// What a subscription takes of the stream: the lines about the watch it names, and about each match
/// that watch minted, or every line where it names none; under the tags it names, or under every
/// tag where it names none.
#[derive(Debug)]
pub(super) struct StreamFilter {
    pub(super) watch: Option<WatchId>,
    pub(super) tags: Vec<DiagnosticTag>,
}

impl StreamFilter {
    /// Whether the stream takes `diagnostic`'s line.
    fn accepts(&self, diagnostic: &Diagnostic) -> bool {
        (self.tags.is_empty() || self.tags.contains(&diagnostic.tag()))
            && self.watch.is_none_or(|watch| {
                diagnostic
                    .watch()
                    .is_some_and(|about| about.id == watch || about.minted_by == Some(watch))
            })
    }
}

/// One client's connection, in [`super::hub::Hub`]'s map from its accept to its end.
pub(super) struct ConnState {
    /// The accepted stream, which mio's accept made non-blocking.
    stream: UnixStream,
    /// What the client has sent and nothing has taken yet: a request a line, the last as far as it
    /// has come.
    read_queue: Vec<u8>,
    /// What is queued for the client: a response, or its stream's lines.
    write_queue: VecDeque<u8>,
    /// Whether the client's input has ended: it asks no more.
    ended: bool,
    role: ConnRole,
}

/// Whether the connection's client has subscribed ([`ConnState::subscribe`]): once, and for as long
/// as the connection stands.
#[derive(Debug)]
enum ConnRole {
    /// It asks, and is sent responses alone.
    Requests,
    /// It is sent the lines its subscription takes, beside the responses to what it asks.
    Sub {
        filter: StreamFilter,
        /// The lines its stream has lost and not told of, for the marker that tells of them
        /// ([`WireLine::missed`]). Written by [`ConnState::push_line`] alone.
        missed: MissedWindow,
    },
}

/// The lines a stream has lost since it was last told of any: none, or how many and since when.
#[derive(Debug, Default, Eq, PartialEq)]
enum MissedWindow {
    #[default]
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

impl ConnState {
    /// A connection over an accepted `stream`, registered as `token` for its client's first request.
    pub(super) fn new(
        mut stream: UnixStream, token: Token, registry: &Registry,
    ) -> io::Result<Self> {
        registry.register(&mut stream, token, Interest::READABLE)?;
        Ok(Self {
            stream,
            read_queue: Vec::new(),
            write_queue: VecDeque::new(),
            ended: false,
            role: ConnRole::Requests,
        })
    }

    /// Read what the client has sent, as far as [`MAX_LINE_BYTES`] of it may stand untaken. A read
    /// that fails is its input's end: the write that follows says whether anybody is left.
    fn read(&mut self) {
        // One byte past the most tells a line that is too long from one that fits.
        let room = MAX_LINE_BYTES + 1 - self.read_queue.len();
        self.ended = match (&self.stream).take(room as u64).read_to_end(&mut self.read_queue) {
            // The end of the input, unless `room` ended the read.
            Ok(count) => count < room,
            // What came before the socket ran dry stands in the queue.
            Err(error) => error.kind() != io::ErrorKind::WouldBlock,
        };
    }

    /// Write what is queued, as far as the client takes it at once. An error says that nobody is
    /// left to take it.
    pub(super) fn flush(&mut self) -> io::Result<()> {
        while !self.write_queue.is_empty() {
            match (&self.stream).write(self.write_queue.as_slices().0) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(written) => {
                    self.write_queue.drain(..written);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// How long the request to take next is, its newline counted, which a client's last may lack.
    /// No request is to be taken while anything stands queued, until it has come whole, or where it
    /// is longer than one may be ([`MAX_LINE_BYTES`]).
    fn request_len(&self) -> Option<usize> {
        if !self.write_queue.is_empty() {
            return None;
        }
        match self.read_queue.iter().take(MAX_LINE_BYTES).position(|&byte| byte == b'\n') {
            Some(newline) => Some(newline + 1),
            None => (self.ended && !self.read_queue.is_empty()).then_some(self.read_queue.len()),
        }
    }

    /// The client's next request, its newline off, once what is queued for it is written. What it
    /// sends meanwhile is read all the same: one that writes a batch before it reads any answer would
    /// else block for good, once each side's socket is full.
    pub(super) fn take_request(&mut self) -> Option<Vec<u8>> {
        self.read();
        // A write that fails here fails again as the tick ends, where the connection does.
        self.flush().ok()?;
        let len = self.request_len()?;
        let mut request: Vec<u8> = self.read_queue.drain(..len).collect();
        request.pop_if(|&mut byte| byte == b'\n');
        Some(request)
    }

    /// Whether a request stands read for the next tick to take: no wake will announce it.
    pub(super) fn is_due(&self) -> bool {
        self.request_len().is_some()
    }

    /// What the connection waits for: more of its client's asking, until that has ended or as much
    /// of it stands untaken as may; room, while anything is queued.
    fn waits_for(&self) -> Option<Interest> {
        let more = !self.ended && self.read_queue.len() <= MAX_LINE_BYTES;
        let room = !self.write_queue.is_empty();
        [more.then_some(Interest::READABLE), room.then_some(Interest::WRITABLE)]
            .into_iter()
            .flatten()
            .reduce(Interest::add)
    }

    /// Have the poll wake it for what it waits for, and for what of that is there already: every
    /// kernel looks as it registers (Linux `fs/eventpoll.c ep_modify`, xnu `bsd/kern/kern_event.c
    /// kevent_register`, FreeBSD `sys/kern/kern_event.c kqueue_register`). So an edge that a tick
    /// met and did not follow up is raised again, and none has to be remembered.
    ///
    /// An error is the connection's end. It is over where it waits for nothing and is not due:
    /// `UnexpectedEof` where its client has asked its last, `InvalidData` where what stands read is
    /// longer than a request may be.
    pub(super) fn wait(&mut self, token: Token, registry: &Registry) -> io::Result<()> {
        match self.waits_for() {
            Some(interest) => registry.reregister(&mut self.stream, token, interest),
            None if self.is_due() => Ok(()),
            None if self.read_queue.is_empty() => Err(io::ErrorKind::UnexpectedEof.into()),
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
        match self.role {
            ConnRole::Requests => {
                self.role = ConnRole::Sub { filter, missed: MissedWindow::Closed };
                Ok(())
            }
            ConnRole::Sub { .. } => Err(filter),
        }
    }

    /// Whether the client has subscribed.
    pub(super) const fn is_subscribed(&self) -> bool {
        matches!(self.role, ConnRole::Sub { .. })
    }

    /// Queue `line` where the client's subscription takes it and it fits, behind a marker for the
    /// lines missed before it; count it missed where the two do not fit ([`WRITE_QUEUE_HIGH_WATER`]).
    /// `bytes` is the line's encoding, made by the first connection that takes the line and read by
    /// the rest: a line none takes is never encoded.
    pub(super) fn push_line(&mut self, line: &WireLine<'_>, bytes: &OnceCell<Vec<u8>>) {
        let ConnRole::Sub { filter, missed } = &mut self.role else {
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
    use specter_core::testkit::key;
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
    fn fresh_conn() -> (ConnState, UnixStream, Poll) {
        let poll = Poll::new().expect("a poll");
        let (stream, client) = UnixStream::pair().expect("a pair of sockets");
        let conn = ConnState::new(stream, TOKEN, poll.registry()).expect("the stream registers");
        (conn, client, poll)
    }

    /// A rebind's line about the watch `id`, which `minted_by` minted where it is a match: the one
    /// line that carries a watch's reference alone.
    fn rebound(id: WatchId, minted_by: Option<WatchId>) -> Diagnostic {
        Diagnostic::WatchRebound { watch: WatchRef { id, name: "build".into(), minted_by } }
    }

    /// A connection whose client subscribed to the lines `filter` takes, and the client's end.
    fn subscribed(filter: StreamFilter) -> (ConnState, UnixStream) {
        let (mut conn, client, _) = fresh_conn();
        conn.subscribe(filter).expect("its first subscribe");
        (conn, client)
    }

    /// The bytes `conn` has queued.
    fn queued(conn: &ConnState) -> Vec<u8> {
        conn.write_queue.iter().copied().collect()
    }

    /// What a subscription with no selection takes: every line.
    const EVERY_LINE: StreamFilter = StreamFilter { watch: None, tags: Vec::new() };

    /// The missed window of `conn`, a subscription.
    fn window(conn: &ConnState) -> &MissedWindow {
        match &conn.role {
            ConnRole::Sub { missed, .. } => missed,
            ConnRole::Requests => panic!("expected Sub role"),
        }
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
        let line = |len: usize| [vec![b'x'; len - 1], vec![b'\n']].concat();
        let full = [line(2), line(MAX_LINE_BYTES - 1)].concat();
        let too_long = line(MAX_LINE_BYTES + 1);

        let (mut conn, _client, poll) = fresh_conn();
        for (ended, read, queued, waits_for, due, end) in [
            // Its client may ask on.
            (false, Vec::new(), 0, MORE, false, None),
            (false, b"a".to_vec(), 0, MORE, false, None),
            (false, line(2), 0, MORE, true, None),
            (false, line(2), 1, BOTH, false, None),
            (false, line(MAX_LINE_BYTES), 0, MORE, true, None),
            (false, full.clone(), 0, None, true, None),
            (false, full, 1, ROOM, false, None),
            (false, too_long.clone(), 0, None, false, Some(io::ErrorKind::InvalidData)),
            (false, too_long, 1, ROOM, false, None),
            // Its client asks no more.
            (true, Vec::new(), 1, ROOM, false, None),
            (true, line(2), 1, ROOM, false, None),
            (true, line(2), 0, None, true, None),
            (true, b"a".to_vec(), 0, None, true, None),
            (true, Vec::new(), 0, None, false, Some(io::ErrorKind::UnexpectedEof)),
        ] {
            let row = format!("ended: {ended}, {} bytes read, {queued} queued", read.len());
            conn.ended = ended;
            conn.read_queue = read;
            conn.write_queue = vec![b'x'; queued].into();
            assert_eq!((conn.waits_for(), conn.is_due()), (waits_for, due), "{row}");
            let waited = conn.wait(TOKEN, poll.registry());
            assert_eq!(waited.err().map(|error| error.kind()), end, "{row}");
        }
    }

    /// A client's requests are taken one at a time, whole however they come: in halves, several in
    /// one write, the last with no newline. None is taken over a response its client has yet to read,
    /// and what the client sends meanwhile is read all the same.
    #[test]
    fn requests_are_taken_in_turn_each_once_the_response_before_it_is_written() {
        let (mut conn, mut client, _poll) = fresh_conn();
        let taken = |conn: &mut ConnState| {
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
        assert_eq!((conn.read_queue.as_slice(), conn.ended), (&b"second\nlast"[..], true));

        let mut response = Vec::new();
        while response.len() < 1 << 20 {
            let _ = client.read_to_end(&mut response);
            conn.flush().unwrap();
        }
        assert_eq!(taken(&mut conn).as_deref(), Some("second"));
        assert_eq!(taken(&mut conn).as_deref(), Some("last"));
        assert_eq!(taken(&mut conn), None);
    }

    /// Of what its client sends no more is read ahead than tells that a line is too long, however
    /// much more waits.
    #[test]
    fn a_client_is_read_ahead_as_far_as_a_request_may_be_long() {
        let (mut conn, mut client, _poll) = fresh_conn();
        let mut sent = 0;
        while let Ok(count) = client.write(&[b'x'; 1024]) {
            sent += count;
            conn.read();
        }
        assert!(sent > MAX_LINE_BYTES + 1, "the socket fills behind what was read: {sent}");
        assert_eq!((conn.read_queue.len(), conn.ended), (MAX_LINE_BYTES + 1, false));
    }

    /// A second subscribe is handed its filter back, and leaves the first as it stands: what the
    /// stream takes, and the count of what it has missed.
    #[test]
    fn a_second_subscribe_leaves_the_first_as_it_stands() {
        let (mut conn, _client) = subscribed(EVERY_LINE);
        conn.write_queue.extend(std::iter::repeat_n(b'x', WRITE_QUEUE_HIGH_WATER));
        conn.push_line(&WireLine::new(at(100), &Diagnostic::SensorOverflow), &OnceCell::new());

        let second = StreamFilter { watch: Some(key(0x42)), tags: Vec::new() };
        let refused = conn.subscribe(second).expect_err("a connection subscribes once");

        assert_eq!(refused.watch, Some(key(0x42)), "handed back");
        conn.push_line(&WireLine::new(at(200), &Diagnostic::SensorOverflow), &OnceCell::new());
        assert_eq!(*window(&conn), MissedWindow::Open { count: 2, since: at(100) });
    }

    /// `push_line` skips a line when the conn is still in `Requests` role — pre-subscribe conns don't
    /// receive lines.
    #[test]
    fn push_line_skips_on_requests_role() {
        let (mut conn, _client, _poll) = fresh_conn();
        conn.push_line(&WireLine::new(at(0), &Diagnostic::SensorOverflow), &OnceCell::new());
        assert!(conn.write_queue.is_empty());
    }

    /// `push_line` skips a line about another watch than the filter's, and leaves it unencoded. The
    /// unfiltered-tail (filter=None) path is covered by `push_line_pushes_on_unfiltered_sub`.
    #[test]
    fn push_line_skips_on_filter_mismatch() {
        let (mut conn, _client) =
            subscribed(StreamFilter { watch: Some(key(0x42)), tags: Vec::new() });
        let other = rebound(key(0x99), None);
        let bytes = OnceCell::new();
        conn.push_line(&WireLine::new(at(0), &other), &bytes);
        assert!(conn.write_queue.is_empty());
        assert_eq!(*window(&conn), MissedWindow::Closed, "a skip is no drop");
        assert_eq!(bytes.get(), None, "a line no conn takes is never encoded");
    }

    /// A conn filtered on a template takes a line about a match it minted — the dynamic watch's
    /// stream — and skips one about a match another template minted.
    #[test]
    fn push_line_filtered_on_a_template_takes_what_it_minted() {
        let template = key(0x42);
        let (mut conn, _client) =
            subscribed(StreamFilter { watch: Some(template), tags: Vec::new() });
        let minted = rebound(key(0x43), Some(template));
        let foreign = rebound(key(0x44), Some(key(0x99)));
        let line = WireLine::new(at(0), &minted);
        conn.push_line(&line, &OnceCell::new());
        conn.push_line(&WireLine::new(at(0), &foreign), &OnceCell::new());
        assert_eq!(queued(&conn), encode_line(&line), "the match's line alone is queued");
    }

    /// A conn filtered on a tag takes a line under it, and skips a line under another.
    #[test]
    fn push_line_filtered_on_a_tag_takes_its_lines_alone() {
        let (mut conn, _client) =
            subscribed(StreamFilter { watch: None, tags: vec![DiagnosticTag::WatchRebound] });
        let rebound = rebound(key(0x42), None);
        let line = WireLine::new(at(0), &rebound);
        conn.push_line(&line, &OnceCell::new());
        conn.push_line(&WireLine::new(at(0), &Diagnostic::SensorOverflow), &OnceCell::new());
        assert_eq!(queued(&conn), encode_line(&line), "the line under the tag alone is queued");
    }

    /// Happy path: an unfiltered Sub-mode conn under the capacity cap queues the line's bytes
    /// verbatim.
    #[test]
    fn push_line_pushes_on_unfiltered_sub() {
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
