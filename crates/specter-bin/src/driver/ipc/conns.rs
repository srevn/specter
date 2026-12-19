//! Per-connection state owned by [`super::hub::Hub`] via `BTreeMap<Token, ConnState>`.
//!
//! Each conn is one mio-registered [`mio::net::UnixStream`] plus the read accumulator, the
//! partial-write residue, and the per-conn role (`Requests` pre-subscribe, `Sub` after).
//!
//! # State-transition ownership
//!
//! Every mutation that touches the per-conn role, the `missed` back-pressure accounting, the
//! `close_after_flush` flag, or the write-queue bytes flows through a typed `&mut self` method on
//! [`ConnState`]. The Hub's kernel-fd surface (listener, per-conn streams, registry clone, accept)
//! keeps its responsibilities; per-conn state-machine mechanics live here as the sole writer set. A
//! future dispatch path that re-implements a capacity gate or a role flip cannot diverge — there is
//! no public field setter to reach for.
//!
//! # Visibility
//!
//! Every export is `pub(in crate::driver)`. The only consumers are [`super::hub::Hub`] (per-conn
//! read/write helpers, fan-out dispatch) and the driver-side IPC handler (the Subscribe arm flips
//! the role through [`ConnState::transition_to_sub`]).

use crate::ipc::framing::encode_line;
use crate::ipc::wire::{WireLine, WireTime};
use specter_core::{Diagnostic, DiagnosticTag, WatchId};
use std::cell::OnceCell;
use std::collections::VecDeque;

/// Per-conn write-queue hard ceiling. No byte path ever pushes past this point — the queue's memory
/// footprint is bounded above by this constant. Matches the framing-level
/// [`crate::ipc::framing::MAX_LINE_BYTES`] cap so a single oversize response (a saturated `list`
/// projection on a busy daemon) wedging the queue has the same backpressure footprint as a hostile
/// read. The two constants own different invariants (framing envelope vs per-conn backpressure) and
/// stay split so a future divergence (chunked diagnostic fan-out with a larger queue, etc.) doesn't
/// have to untangle them.
///
/// # Two-cap discipline
///
/// `WRITE_QUEUE_HIGH_WATER` is the *hard* ceiling. The *soft* cap every legitimate push honours is
/// [`ACCEPT_CAP`], which sits [`RESPONSE_TOO_BIG_RESERVE`] bytes below the hard ceiling. The reserve
/// is sacrosanct: only [`ConnState::push_error_in_reserve`] reaches it, and only with a single
/// structured [`crate::ipc::protocol::WireErrorCode::ResponseTooBig`] Err line. Every other writer
/// ([`ConnState::push_response`], [`ConnState::push_line`]) refuses bytes that would push the queue
/// past `ACCEPT_CAP`. Reaching the hard ceiling is then a structural invariant of the reserve writer
/// — not a runtime check against pathological accumulation.
pub(in crate::driver) const WRITE_QUEUE_HIGH_WATER: usize = 256 * 1024;

/// Bytes held at the top of [`WRITE_QUEUE_HIGH_WATER`] for the structured
/// [`crate::ipc::protocol::WireErrorCode::ResponseTooBig`] Err line. Sized for one render of:
///
/// ```text
/// {"kind":"err","code":"response_too_big",
///  "error":"response of N bytes exceeds per-conn cap of M bytes"}\n
/// ```
///
/// (~120 bytes worst case at u64-sized byte counts) — the 1 KiB figure is 8× headroom against the
/// actual line width, structurally witnessed by the `debug_assert!` in
/// [`ConnState::push_error_in_reserve`]. The reserve is owned by the `ResponseTooBig` path — no other
/// writer reaches it — so the headroom also absorbs the pathological case where a peer pipelines
/// several over-water requests on one conn and stacks multiple Err lines into the reserve before
/// the first flush.
pub(in crate::driver) const RESPONSE_TOO_BIG_RESERVE: usize = 1024;

/// Soft cap every legitimate write path honours. Bytes above this drop into the structured-Err path
/// ([`ConnState::push_response`]'s Refused arm via the upstream [`super::hub::Hub::enqueue_response`]
/// Refused arm) or the missed-marker accumulator (a line [`ConnState::push_line`] drops). Computed
/// as [`WRITE_QUEUE_HIGH_WATER`] − [`RESPONSE_TOO_BIG_RESERVE`] so the arithmetic relationship
/// between the two cap surfaces is single-source: bumping either constant moves `ACCEPT_CAP` with it.
pub(in crate::driver) const ACCEPT_CAP: usize = WRITE_QUEUE_HIGH_WATER - RESPONSE_TOO_BIG_RESERVE;

/// What a subscription takes of the stream: the lines about the watch it names, and about each match
/// that watch minted, or every line where it names none; under the tags it names, or under every
/// tag where it names none.
#[derive(Debug)]
pub(in crate::driver) struct StreamFilter {
    pub(in crate::driver) watch: Option<WatchId>,
    pub(in crate::driver) tags: Vec<DiagnosticTag>,
}

impl StreamFilter {
    /// Whether the stream takes `diagnostic`'s line.
    fn accepts(&self, diagnostic: &Diagnostic) -> bool {
        (self.tags.is_empty() || self.tags.contains(&diagnostic.tag()))
            && self.watch.is_none_or(|watch| {
                diagnostic_sub(diagnostic)
                    .is_some_and(|about| about.watch == watch || about.minted_by == Some(watch))
            })
    }
}

/// What a line is about, as a filtered stream reads it: a watch, and the template that minted it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct DiagnosticSub {
    watch: WatchId,
    minted_by: Option<WatchId>,
}

/// What `diagnostic` is about, as a filtered stream reads it. A `profile`-keyed line (`WatchReaped`,
/// `WatchParked`, …) is about no watch and reaches unfiltered subscribers only.
///
/// Total over the [`Diagnostic`] enum — a new core variant is a compile error here. The verbose
/// `None`-arm enumeration is deliberate: a future variant carrying a watch that this function
/// silently projects to `None` would be a `wait` bug; the exhaustive `match` forces the author to
/// pick a side at the point of variant introduction.
const fn diagnostic_sub(diagnostic: &Diagnostic) -> Option<DiagnosticSub> {
    use Diagnostic as D;
    match diagnostic {
        D::WatchAttached { sub, .. }
        | D::WatchFired { sub, .. }
        | D::RunFailed { sub, .. }
        | D::WatchDetached { sub, .. }
        | D::WatchRebound { sub }
        | D::EffectCompleteUnawaited { sub, .. } => {
            Some(DiagnosticSub { watch: sub.id, minted_by: sub.minted_by })
        }

        // A watch the engine no longer holds names no template.
        D::EffectCompleteForUnknownWatch { id, .. } => {
            Some(DiagnosticSub { watch: *id, minted_by: None })
        }

        // A pass's lines are about the template that runs it.
        D::DiscoveryMinted { template, .. }
        | D::DiscoveryUnsupportedAnchorKind { template, .. }
        | D::DiscoveryFanoutThreshold { template, .. }
        | D::DiscoveryDenied { template, .. } => {
            Some(DiagnosticSub { watch: *template, minted_by: None })
        }

        D::StaleProbeResponse { .. }
        | D::StaleTimer { .. }
        | D::ProbeVanished { .. }
        | D::ProbeFailed { .. }
        | D::EventClassDropped { .. }
        | D::EventOutsideProofObject { .. }
        | D::EventOnUnwatchedResource { .. }
        | D::EventNoConsumer { .. }
        | D::KernelWatchRefused { .. }
        | D::BoundNotAsRead { .. }
        | D::PendingPathLookFailed { .. }
        | D::PendingPathAwaitingSegment { .. }
        | D::PendingPathUnwatchable { .. }
        | D::PendingPathMaterialized { .. }
        | D::WatchReaped { .. }
        | D::WatchParked { .. }
        | D::WatchClaimPurged { .. }
        | D::AnchorKindMismatch { .. }
        | D::SpliceCrossedUncovered { .. }
        | D::EventAbsorbedByRun { .. }
        | D::QuiescenceCeilingUnreadable { .. }
        | D::QuiescenceUnreadable { .. }
        | D::SensorOverflow
        | D::QuiescenceAbsorbed { .. }
        | D::AbsorbArmed { .. }
        | D::InvalidBurstTransition { .. } => None,
    }
}

/// Connection state held on [`super::hub::Hub`]'s `conns: BTreeMap<Token, ConnState>`.
///
/// One per accepted operator IPC client. Drops when `Hub::terminate_conn` removes the entry from
/// the map, closing the underlying socket fd and (after explicit `Registry::deregister` at the call
/// site) freeing the mio-side registration.
pub(in crate::driver) struct ConnState {
    /// The mio-wrapped accepted stream. Owned for the lifetime of the entry; `Drop` closes the fd.
    /// Holds mio's `IoSource` wrapping of the underlying `std::os::unix::net::UnixStream` — the
    /// non-blocking flag is set by mio at accept time, so no extra `set_nonblocking` is required at
    /// this constructor.
    pub(in crate::driver) stream: mio::net::UnixStream,
    /// The mio Token registered against the [`super::hub::Hub`] Poll registry. Kept on the struct
    /// so `Hub::drain_writable` / `terminate_conn` can reach the registry without re-deriving the
    /// token from the map key.
    pub(in crate::driver) token: mio::Token,
    /// Line accumulator. `Hub::read_conn_into_lines` appends every `read` chunk here and slices out
    /// LF-delimited lines. Pre-allocated to `1024` bytes — comfortably above the typical `Status` /
    /// `Show` verb size while keeping the cold start allocation small.
    pub(in crate::driver) read_buf: Vec<u8>,
    /// Pending write residue: response bytes the previous `drain_writable` could not flush due to
    /// kernel-side backpressure, plus any diagnostic bytes queued by the fan-out path in this tick.
    /// `VecDeque` lets `drain_writable` slice off the consumed prefix without copying the tail
    /// forward.
    pub(in crate::driver) write_queue: VecDeque<u8>,
    /// Conn role — pre-subscribe `Requests` or post-subscribe `Sub`. The role gate controls whether
    /// the fan-out path delivers diagnostics into `write_queue`: only `Sub` conns receive them.
    pub(in crate::driver) role: ConnRole,
    /// Set when the next successful flush of `write_queue` should terminate the conn. Lifecycle:
    ///
    /// - **Oversize input** (the read accumulator exceeds [`crate::ipc::framing::MAX_LINE_BYTES`]
    ///   or a complete line crosses the cap): set true via [`ConnState::arm_close_after_flush`].
    /// - **Over-cap response** (a verb projection serializes into a payload that would push the queue
    ///   past [`ACCEPT_CAP`]): set true via [`ConnState::push_response`]'s overflow arm. The
    ///   structured [`crate::ipc::protocol::WireErrorCode::ResponseTooBig`] Err line is queued into
    ///   the reserve via [`ConnState::push_error_in_reserve`] by the upstream
    ///   [`super::hub::Hub::enqueue_response`], so the flush carries the operator-actionable signal
    ///   ahead of the close.
    ///
    /// `drain_writable` observes the flag when the queue empties via a successful flush; the
    /// Hub-level `try_terminate_if_idle` handles the queue-empty-at-arm case (where no WRITABLE edge
    /// would ever run `drain_writable`). Together the two paths cover both arming shapes:
    /// bytes-queued → flush-then-terminate, empty-queue → terminate-inline.
    pub(in crate::driver) close_after_flush: bool,
}

/// Per-conn role axis. A fresh conn enters [`ConnRole::Requests`]; the Subscribe verb's handler flips
/// it to [`ConnRole::Sub`] via [`ConnState::transition_to_sub`] *after* the `SubscribeAck` bytes
/// are already in the `write_queue` — the ack-before-fanout ordering the wire-side regression test
/// pins.
#[derive(Debug)]
pub(in crate::driver) enum ConnRole {
    /// Request/response shape: every line is parsed as a `WireRequest` and answered with a
    /// `ResponsePayload`. The fan-out path skips `Requests` conns.
    Requests,
    /// Diagnostic subscriber shape: the fan-out path appends [`WireLine`]s to the `write_queue`.
    /// `filter` holds the stream to what the subscribe named; `missed` accumulates
    /// dropped-due-to-backpressure lines for the next `Missed` marker emission.
    Sub {
        /// What the stream takes ([`StreamFilter::accepts`]): its watch resolved server-side at
        /// Subscribe time, so a typo never reaches the fan-out path.
        filter: StreamFilter,
        /// Back-pressure marker window — count + start-of-window timestamp pair, or the closed state.
        /// Flushed lazily as the stream's marker ([`WireLine::missed`]) before the next dispatched
        /// diagnostic so causal order is preserved on the wire. Written by [`ConnState::push_line`]
        /// alone: opened or bumped at a capacity refusal ([`MissedWindow::record_drop`]), closed as
        /// its marker flushes.
        missed: MissedWindow,
    },
}

/// Back-pressure marker window. Either no drops are pending since the last flush
/// ([`MissedWindow::Closed`]), or one-or-more diagnostics have been dropped since `since`, the time
/// of the line the `0 → 1` transition dropped ([`MissedWindow::Open`]).
///
/// The sum type makes the impossible state (`count > 0 ∧ since.is_none()`) structurally
/// unrepresentable — the `count > 0 ⇒ since.is_some()` invariant is enforced by the type, not a
/// rustdoc rule, so [`ConnState::push_line`] needs no defensive `unwrap_or(at)` at marker
/// construction.
///
/// Operators reading a `_missed` marker see start-of-window time (when the drops began), not flush
/// time (when the daemon got around to mentioning them) — the marker's `at` is the captured `since`,
/// not the dispatch-time stamp.
#[derive(Debug, Default, Eq, PartialEq)]
pub(in crate::driver) enum MissedWindow {
    /// No drops pending since the last successful marker flush.
    #[default]
    Closed,
    /// `count` diagnostics dropped since `since`, the wall-clock captured at the 0→1 transition.
    /// `count` is `saturating_add`-bumped on every subsequent drop; a wedged subscriber dropping
    /// `2^32` events would saturate at `u32::MAX`, though in practice the per-conn write-side
    /// disconnect fires long before.
    Open {
        /// Number of diagnostics dropped in the open window.
        count: u32,
        /// The first dropped line's time, the marker's own when the window flushes — operators see
        /// when drops began, not flush time.
        since: WireTime,
    },
}

impl MissedWindow {
    /// Record one capacity-refused line, said at `at`. The `Closed → Open` edge keeps `at` as
    /// `since`; subsequent drops in the same window `saturating_add`-bump `count` and preserve
    /// `since`.
    pub(in crate::driver) fn record_drop(&mut self, at: &WireTime) {
        match self {
            Self::Closed => *self = Self::Open { count: 1, since: at.clone() },
            Self::Open { count, .. } => *count = count.saturating_add(1),
        }
    }
}

/// Outcome of one [`ConnState::push_response`] attempt.
#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub(in crate::driver) enum PushOutcome {
    /// Bytes pushed; the caller may want to arm WRITABLE interest (done in bulk by
    /// [`super::hub::Hub::arm_writable_interests`] at end of tick).
    Accepted,
    /// Bytes did NOT fit; `close_after_flush` was armed internally. The Hub-level caller pairs this
    /// with [`super::hub::Hub::try_terminate_if_idle`] so a refusal against a previously-empty queue
    /// terminates the conn inline (rather than lingering with an armed close that no WRITABLE edge
    /// will ever observe).
    Refused,
}

impl ConnState {
    /// Construct a fresh conn from an accepted mio stream + the token it will register under.
    ///
    /// The stream is already non-blocking via mio's accept path (`mio::net::UnixListener::accept`
    /// returns a non-blocking stream irrespective of the listener's flag, per mio's `IoSource`
    /// convention) — no extra `set_nonblocking` call is required here.
    ///
    /// Buffers pre-allocate `1024` bytes apiece: above the typical IPC verb / response size, below
    /// the page boundary that would otherwise dirty a fresh page for every cold-start client.
    pub(in crate::driver) fn new(stream: mio::net::UnixStream, token: mio::Token) -> Self {
        Self {
            stream,
            token,
            read_buf: Vec::with_capacity(1024),
            write_queue: VecDeque::with_capacity(1024),
            role: ConnRole::Requests,
            close_after_flush: false,
        }
    }

    /// Flip the conn's role to [`ConnRole::Sub`].
    ///
    /// The ack-ordering contract (`SubscribeAck` bytes precede every future diagnostic on the wire)
    /// is enforced *at the call site* by enqueueing the ack into `write_queue` BEFORE invoking this
    /// method. The fan-out path skips `Requests` conns, so any diagnostic emission between the ack
    /// enqueue and this role flip is structurally absent from this conn's queue.
    ///
    /// One-shot-per-conn is the contract: a fresh conn enters `Requests`, flips to `Sub` once, and
    /// never flips back. The *structural* gate lives at the [`super::dispatch`] Subscribe handler —
    /// a repeat Subscribe on a `Sub` conn returns
    /// [`crate::ipc::protocol::WireErrorCode::AlreadySubscribed`] before reaching this method. The
    /// `debug_assert!` here is the contract witness: any future caller that bypasses the handler
    /// gate fails loudly in debug builds.
    pub(in crate::driver) fn transition_to_sub(&mut self, filter: StreamFilter) {
        debug_assert!(
            matches!(self.role, ConnRole::Requests),
            "transition_to_sub on non-Requests role — the Subscribe handler gate is bypassed",
        );
        self.role = ConnRole::Sub { filter, missed: MissedWindow::Closed };
    }

    /// Set `close_after_flush`. Idempotent — repeated calls are a no-op (a peer triggering close
    /// from multiple paths in one tick, e.g. an oversize line and an over-water response,
    /// legitimately arms the same flag through different entry points).
    ///
    /// Does NOT terminate. Termination is a Hub concern (needs the mio Poll registry to deregister
    /// the stream); the Hub-level call sites pair this with
    /// [`super::hub::Hub::try_terminate_if_idle`] at the right moment — typically *after* the
    /// in-flight processing pass that may have pushed response bytes into the queue.
    pub(in crate::driver) const fn arm_close_after_flush(&mut self) {
        self.close_after_flush = true;
    }

    /// Queue `line` where this conn takes it and it fits, a pending marker before it; count it missed
    /// where it does not fit. `bytes` is the line's encoding, made by the first conn that takes the
    /// line and read by the rest: a line no conn takes is never encoded.
    ///
    /// Sole mutator of [`ConnRole::Sub::missed`]; the open-window invariant lives on [`MissedWindow`]
    /// itself, so this method's concern is the dispatch / capacity verdict, not the field shape.
    ///
    /// Axes evaluated in order:
    /// 1. `close_after_flush` → skipped (closing conn doesn't accumulate fresh lines).
    /// 2. `role != Sub` → skipped (pre-subscribe conn).
    /// 3. A line the `filter` does not accept ([`StreamFilter::accepts`]) → skipped.
    /// 4. Capacity gate: combined `(queue_len + marker + line)` must fit under [`ACCEPT_CAP`]. The
    ///    fan-out honours the response-cap reserve too — a streamed line that could fill the reserve
    ///    would deny the next [`crate::ipc::protocol::WireErrorCode::ResponseTooBig`] Err its
    ///    guaranteed-fit space. When the combined size does not fit, the line drops and
    ///    [`MissedWindow::record_drop`] bumps the window — opening one on the `Closed → Open` edge
    ///    or `saturating_add`-bumping `count` on a subsequent drop.
    /// 5. Otherwise: flush any pending Missed marker (carrying the open window's `since` as the
    ///    marker's `at` so operators see start-of-window time, not flush time), close the window,
    ///    then push the line's bytes.
    ///
    /// A drop that opens the window keeps the line's own time as `since`, and the marker carries
    /// that, never the time of the line that flushes it.
    pub(in crate::driver) fn push_line(&mut self, line: &WireLine<'_>, bytes: &OnceCell<Vec<u8>>) {
        if self.close_after_flush {
            return;
        }
        let ConnRole::Sub { filter, missed } = &mut self.role else {
            return;
        };
        // A marker is no line of the fan-out's: each conn writes its own, from its window.
        if !line.body().diagnostic().is_some_and(|diagnostic| filter.accepts(diagnostic)) {
            return;
        }
        let bytes = bytes.get_or_init(|| encode_line(line));

        // Pre-build the marker line, empty where no missed window is open. The sum type guarantees
        // `since` is present whenever `count > 0` — no defensive fallback is needed.
        let marker = match missed {
            MissedWindow::Open { count, since } => {
                encode_line(&WireLine::missed(since.clone(), *count))
            }
            MissedWindow::Closed => Vec::new(),
        };

        let queue_len = self.write_queue.len();
        let combined = queue_len.saturating_add(marker.len()).saturating_add(bytes.len());
        if combined > ACCEPT_CAP {
            missed.record_drop(line.at());
            return;
        }

        *missed = MissedWindow::Closed;
        self.write_queue.extend(marker);
        self.write_queue.extend(bytes);
    }

    /// Push response bytes into the `write_queue`.
    ///
    /// Capacity-gated on the soft cap: if the projected queue length would exceed [`ACCEPT_CAP`]
    /// (the soft cap, sitting [`RESPONSE_TOO_BIG_RESERVE`] bytes below [`WRITE_QUEUE_HIGH_WATER`]),
    /// the queue is left untouched and `close_after_flush` is armed via
    /// [`Self::arm_close_after_flush`]. The Hub-level [`super::hub::Hub::enqueue_response`] pairs
    /// the `Refused` outcome with [`Self::push_error_in_reserve`] (queueing the structured
    /// `ResponseTooBig` Err into the reserve so operators see an actionable signal ahead of the
    /// close) and then [`super::hub::Hub::try_terminate_if_idle`] (a no-op once the Err line
    /// populated the queue — the flush-then-terminate path on the next WRITABLE drain handles
    /// teardown).
    pub(in crate::driver) fn push_response(&mut self, bytes: &[u8]) -> PushOutcome {
        if self.write_queue.len().saturating_add(bytes.len()) > ACCEPT_CAP {
            self.arm_close_after_flush();
            return PushOutcome::Refused;
        }
        self.write_queue.extend(bytes);
        PushOutcome::Accepted
    }

    /// Append the pre-encoded `ResponseTooBig` Err line bytes into the per-conn reserve
    /// unconditionally. Total fn — the structural invariant the [`ACCEPT_CAP`] /
    /// [`RESPONSE_TOO_BIG_RESERVE`] split encodes guarantees the reserve has room regardless of the
    /// prior queue state, so refusal is unrepresentable.
    ///
    /// Sole caller: [`super::hub::Hub::enqueue_response`]'s Refused arm — paired with the upstream
    /// [`Self::push_response`] refusal that already armed `close_after_flush`. The Hub builds the
    /// `ResponsePayload::Err { code: ResponseTooBig, error: ... }`, encodes the line, and calls
    /// through here; this method owns the reserve-write half of the contract and stays unaware of
    /// the wire vocabulary so the cap arithmetic lives single-source alongside the rest of the
    /// per-conn state.
    ///
    /// # Invariant (debug-asserted)
    ///
    /// `bytes.len() <= RESPONSE_TOO_BIG_RESERVE`. The current Err shape
    /// (`{"kind":"err","code":"response_too_big","error":"response of N bytes exceeds per-conn cap
    /// of M bytes"}\n`) is ~120 bytes at u64-sized counts; the 1 KiB reserve carries 8× headroom. A
    /// future Err rendering that grew past the reserve would trip the assert in debug builds,
    /// prompting the operator to widen `RESPONSE_TOO_BIG_RESERVE` rather than silently overrun
    /// [`WRITE_QUEUE_HIGH_WATER`].
    pub(in crate::driver) fn push_error_in_reserve(&mut self, bytes: &[u8]) {
        debug_assert!(
            bytes.len() <= RESPONSE_TOO_BIG_RESERVE,
            "ResponseTooBig Err line ({} bytes) exceeds RESPONSE_TOO_BIG_RESERVE ({} bytes); \
             widen the reserve",
            bytes.len(),
            RESPONSE_TOO_BIG_RESERVE,
        );
        self.write_queue.extend(bytes);
    }
}

impl std::fmt::Debug for ConnState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnState")
            .field("token", &self.token)
            .field("read_buf_len", &self.read_buf.len())
            .field("write_queue_len", &self.write_queue.len())
            .field("role", &self.role)
            .field("close_after_flush", &self.close_after_flush)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use specter_core::testkit::key;
    use specter_core::{
        CorrelationId, DetachReason, EffectOutcome, Failures, LossyPath, ProbeCorrelation,
        Termination, WatchRef,
    };
    use std::num::NonZeroU32;
    use std::path::Path;
    use std::time::{Duration, SystemTime};

    /// The time `secs` past the epoch, as a line carries it.
    fn at(secs: u64) -> WireTime {
        WireTime::from(SystemTime::UNIX_EPOCH + Duration::from_secs(secs))
    }

    /// Pair a `ConnState` with one end of a `UnixStream::pair()`. The other end is returned as
    /// `_peer` so tests can `drop(_peer)` if they want to model peer-gone, or simply let it live
    /// through the test's lifetime. The wrapping reflects that every `ConnState` needs a real fd to
    /// construct (mio's accepted-stream requirement), even when the tests don't exercise the IO path.
    fn fresh_conn() -> (ConnState, mio::net::UnixStream) {
        let (stream, peer) = mio::net::UnixStream::pair().expect("socketpair");
        (ConnState::new(stream, mio::Token(0x100)), peer)
    }

    /// A rebind's line about the watch `id`, which `minted_by` minted where it is a match: the one
    /// line that carries a watch's reference alone.
    fn rebound(id: WatchId, minted_by: Option<WatchId>) -> Diagnostic {
        Diagnostic::WatchRebound { sub: WatchRef { id, name: "build".into(), minted_by } }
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

    /// A fresh conn lands in `Requests` with empty buffers and no pending close — the structural
    /// floor every other test builds on.
    #[test]
    fn new_conn_starts_in_requests_with_empty_buffers() {
        let (conn, _peer) = fresh_conn();
        assert!(matches!(conn.role, ConnRole::Requests));
        assert_eq!(conn.read_buf, [] as [u8; 0]);
        assert!(conn.write_queue.is_empty());
        assert!(!conn.close_after_flush);
        assert_eq!(conn.token, mio::Token(0x100));
    }

    /// `transition_to_sub` flips the role and initializes the Sub-side accounting (the filter it is
    /// handed, missed window closed) to the fresh-window defaults. Pins the post-flip shape.
    #[test]
    fn transition_to_sub_initializes_sub_state() {
        let (mut conn, _peer) = fresh_conn();
        conn.transition_to_sub(EVERY_LINE);
        match conn.role {
            ConnRole::Sub { filter, missed } => {
                assert_eq!(filter.watch, None);
                assert_eq!(filter.tags, [] as [DiagnosticTag; 0]);
                assert_eq!(missed, MissedWindow::Closed);
            }
            ConnRole::Requests => panic!("expected Sub role after transition"),
        }
    }

    /// `arm_close_after_flush` is idempotent — repeated calls are silent no-ops. The fan-out path
    /// and the read drain both reach the method in the same tick when a peer streams an oversize
    /// payload that also triggers an over-water response; the second arm must not panic in release
    /// nor debug.
    #[test]
    fn arm_close_after_flush_is_idempotent() {
        let (mut conn, _peer) = fresh_conn();
        conn.arm_close_after_flush();
        conn.arm_close_after_flush();
        assert!(conn.close_after_flush);
    }

    /// `push_line` skips a line when the conn is armed for close — closing conns drain their existing
    /// residue then terminate; no fresh lines accumulate on the way out.
    #[test]
    fn push_line_skips_on_close_after_flush() {
        let (mut conn, _peer) = fresh_conn();
        conn.transition_to_sub(EVERY_LINE);
        conn.arm_close_after_flush();
        conn.push_line(&WireLine::new(at(0), &Diagnostic::SensorOverflow), &OnceCell::new());
        assert!(conn.write_queue.is_empty(), "no bytes leak past the gate");
        assert_eq!(*window(&conn), MissedWindow::Closed, "a skip is no drop");
    }

    /// `push_line` skips a line when the conn is still in `Requests` role — pre-subscribe conns don't
    /// receive lines.
    #[test]
    fn push_line_skips_on_requests_role() {
        let (mut conn, _peer) = fresh_conn();
        conn.push_line(&WireLine::new(at(0), &Diagnostic::SensorOverflow), &OnceCell::new());
        assert!(conn.write_queue.is_empty());
    }

    /// `push_line` skips a line about another watch than the filter's, and leaves it unencoded. The
    /// unfiltered-tail (filter=None) path is covered by `push_line_pushes_on_unfiltered_sub`.
    #[test]
    fn push_line_skips_on_filter_mismatch() {
        let (mut conn, _peer) = fresh_conn();
        conn.transition_to_sub(StreamFilter { watch: Some(key(0x42)), tags: Vec::new() });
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
        let (mut conn, _peer) = fresh_conn();
        let template = key(0x42);
        conn.transition_to_sub(StreamFilter { watch: Some(template), tags: Vec::new() });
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
        let (mut conn, _peer) = fresh_conn();
        conn.transition_to_sub(StreamFilter {
            watch: None,
            tags: vec![DiagnosticTag::WatchRebound],
        });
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
        let (mut conn, _peer) = fresh_conn();
        conn.transition_to_sub(EVERY_LINE);
        let line = WireLine::new(at(0), &Diagnostic::SensorOverflow);
        conn.push_line(&line, &OnceCell::new());
        assert_eq!(queued(&conn), encode_line(&line));
    }

    /// Capacity gate: a line whose projected queue length crosses [`ACCEPT_CAP`] drops, opening the
    /// missed window at its time. No bytes leak into the queue.
    #[test]
    fn push_line_drops_and_bumps_missed_on_capacity_overflow() {
        let (mut conn, _peer) = fresh_conn();
        conn.transition_to_sub(EVERY_LINE);
        // Pre-fill near the soft cap so a line overflows it.
        conn.write_queue.extend(std::iter::repeat_n(b'x', ACCEPT_CAP - 10));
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
        let (mut conn, _peer) = fresh_conn();
        conn.transition_to_sub(EVERY_LINE);
        conn.write_queue.extend(std::iter::repeat_n(b'x', ACCEPT_CAP - 5));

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
        let (mut conn, _peer) = fresh_conn();
        conn.transition_to_sub(EVERY_LINE);
        // Drive one drop to open a missed window.
        conn.write_queue.extend(std::iter::repeat_n(b'x', ACCEPT_CAP - 5));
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
        let (mut conn, _peer) = fresh_conn();
        conn.transition_to_sub(EVERY_LINE);
        conn.write_queue.extend(std::iter::repeat_n(b'x', ACCEPT_CAP - 5));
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
        let (mut conn, _peer) = fresh_conn();
        conn.transition_to_sub(EVERY_LINE);
        // Drive one drop to open the marker window.
        conn.write_queue.extend(std::iter::repeat_n(b'x', ACCEPT_CAP - 5));
        conn.push_line(&WireLine::new(at(100), &Diagnostic::SensorOverflow), &OnceCell::new());

        // Room for the marker or for the line, and not for both.
        let line = WireLine::new(at(200), &Diagnostic::SensorOverflow);
        let room = encode_line(&WireLine::missed(at(100), 1)).len() + encode_line(&line).len() - 1;
        conn.write_queue.clear();
        conn.write_queue.extend(std::iter::repeat_n(b'x', ACCEPT_CAP - room));
        conn.push_line(&line, &OnceCell::new());
        assert_eq!(
            conn.write_queue.len(),
            ACCEPT_CAP - room,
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
        let (mut conn, _peer) = fresh_conn();
        conn.transition_to_sub(EVERY_LINE);
        conn.write_queue.extend(std::iter::repeat_n(b'x', ACCEPT_CAP - 5));
        conn.push_line(&WireLine::new(at(100), &Diagnostic::SensorOverflow), &OnceCell::new());

        conn.write_queue.clear();

        conn.push_line(&WireLine::new(at(200), &Diagnostic::SensorOverflow), &OnceCell::new());
        assert_eq!(
            *window(&conn),
            MissedWindow::Closed,
            "window resets to Closed on the flush edge"
        );
    }

    /// Happy path: `push_response` lands the bytes verbatim when the queue has room.
    #[test]
    fn push_response_pushes_within_capacity() {
        let (mut conn, _peer) = fresh_conn();
        let bytes = b"{\"kind\":\"ok\"}\n";
        let outcome = conn.push_response(bytes);
        assert_eq!(outcome, PushOutcome::Accepted);
        let queued: Vec<u8> = conn.write_queue.iter().copied().collect();
        assert_eq!(queued, bytes);
        assert!(!conn.close_after_flush);
    }

    /// Over-water response: the queue stays untouched and `close_after_flush` is armed. The
    /// bytes-discarded-on-overflow arm is the structural fix for the linger bug: a refused response
    /// into a previously-empty queue is paired with `try_terminate_if_idle` at the Hub call site.
    #[test]
    fn push_response_arms_close_on_capacity_overflow() {
        let (mut conn, _peer) = fresh_conn();
        let huge = vec![b'x'; ACCEPT_CAP + 1];
        let outcome = conn.push_response(&huge);
        assert_eq!(outcome, PushOutcome::Refused);
        assert!(conn.write_queue.is_empty(), "refused bytes never reach the queue");
        assert!(conn.close_after_flush, "arm fires on overflow");
    }

    /// An already-armed conn (`close_after_flush=true`) still accepts further `push_response` calls
    /// within capacity — the arm only gates the conn's future termination, not the in-flight queue
    /// extension. Pins that a single arming path doesn't race-disable subsequent legitimate
    /// responses.
    #[test]
    fn push_response_within_capacity_after_arm_still_succeeds() {
        let (mut conn, _peer) = fresh_conn();
        conn.arm_close_after_flush();
        let bytes = b"{\"kind\":\"ok\"}\n";
        let outcome = conn.push_response(bytes);
        assert_eq!(outcome, PushOutcome::Accepted);
        let queued: Vec<u8> = conn.write_queue.iter().copied().collect();
        assert_eq!(queued, bytes);
    }

    /// `push_error_in_reserve` extends the `write_queue` unconditionally — the reserve carries no
    /// soft-cap gate. The pre-existing queue state is preserved; the new bytes append at the tail.
    /// Pins the total-fn contract `Hub::enqueue_response`'s Refused arm depends on (the reserve
    /// invariant `ACCEPT_CAP + RESPONSE_TOO_BIG_RESERVE = WRITE_QUEUE_HIGH_WATER` makes refusal
    /// unrepresentable).
    #[test]
    fn push_error_in_reserve_extends_queue_unconditionally() {
        let (mut conn, _peer) = fresh_conn();
        // Pre-fill at exactly the soft cap — push_error_in_reserve must still succeed because the
        // reserve sits above ACCEPT_CAP.
        conn.write_queue.extend(std::iter::repeat_n(b'x', ACCEPT_CAP));
        let error_line: &[u8] =
            b"{\"kind\":\"err\",\"code\":\"response_too_big\",\"error\":\"x\"}\n";
        assert!(
            error_line.len() <= RESPONSE_TOO_BIG_RESERVE,
            "sample Err line fits the reserve invariant",
        );
        conn.push_error_in_reserve(error_line);
        assert_eq!(
            conn.write_queue.len(),
            ACCEPT_CAP + error_line.len(),
            "Err line appended verbatim past the soft cap into the reserve",
        );
    }

    /// In debug builds, an Err line wider than [`RESPONSE_TOO_BIG_RESERVE`] trips the
    /// [`ConnState::push_error_in_reserve`] `debug_assert!`. Pins the structural witness that the
    /// reserve sizing assumption is checked in lockstep with the rendered Err shape — a future
    /// rendering that grew past the reserve would fail this test loudly, prompting the operator to
    /// widen `RESPONSE_TOO_BIG_RESERVE` before silently overrunning `WRITE_QUEUE_HIGH_WATER` in
    /// release.
    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "exceeds RESPONSE_TOO_BIG_RESERVE")]
    fn push_error_in_reserve_oversize_panics_in_debug() {
        let (mut conn, _peer) = fresh_conn();
        let oversize = vec![b'x'; RESPONSE_TOO_BIG_RESERVE + 1];
        conn.push_error_in_reserve(&oversize);
    }

    /// Every [`Diagnostic`] variant about a watch projects to it, a line about a watch the engine
    /// holds with the template that minted it, and a pass's line to its template. A regression here
    /// is a `wait <name>` bug.
    #[test]
    fn diagnostic_sub_pairs_each_line_with_its_template() {
        let (watch, template) = (key(1), key(2));
        let about = |watch, minted_by| Some(DiagnosticSub { watch, minted_by });
        let held = WatchRef { id: watch, name: "t@/srv/a".into(), minted_by: Some(template) };
        for line in [
            Diagnostic::WatchAttached { sub: held.clone(), profile: watch },
            Diagnostic::WatchFired {
                sub: held.clone(),
                profile: watch,
                count: NonZeroU32::MIN,
                forced: None,
            },
            Diagnostic::RunFailed {
                sub: held.clone(),
                profile: watch,
                commands: NonZeroU32::MIN,
                failures: Failures { count: NonZeroU32::MIN, last: Termination::Exit { code: 1 } },
            },
            Diagnostic::WatchDetached {
                sub: held.clone(),
                profile: watch,
                reason: DetachReason::TemplateDetached,
                running: None,
            },
            Diagnostic::WatchRebound { sub: held.clone() },
            Diagnostic::EffectCompleteUnawaited {
                sub: held,
                profile: watch,
                correlation: CorrelationId::default(),
                outcome: EffectOutcome::Ok,
            },
        ] {
            assert_eq!(diagnostic_sub(&line), about(watch, Some(template)), "{line:?}");
        }
        // A watch the engine no longer holds names no template.
        assert_eq!(
            diagnostic_sub(&Diagnostic::EffectCompleteForUnknownWatch {
                id: watch,
                correlation: CorrelationId::default(),
                outcome: EffectOutcome::Ok,
            }),
            about(watch, None),
        );
        let path = LossyPath::from(Path::new("/srv/a"));
        assert_eq!(
            diagnostic_sub(&Diagnostic::DiscoveryDenied { template, path }),
            about(template, None)
        );
    }

    /// `profile`-keyed and metadata-only variants project to `None` — they reach unfiltered
    /// subscribers, never filtered ones. Catches a future variant that carries a watch but lands in
    /// the wrong arm.
    #[test]
    fn diagnostic_sub_profile_keyed_returns_none() {
        let watch = key(0xAA);
        assert_eq!(diagnostic_sub(&Diagnostic::WatchReaped { profile: watch }), None);
        assert_eq!(diagnostic_sub(&Diagnostic::ProbeVanished { profile: watch }), None);
        assert_eq!(
            diagnostic_sub(&Diagnostic::StaleProbeResponse {
                owner: watch,
                correlation: ProbeCorrelation::from(7),
            }),
            None
        );
    }
}
