//! The driver's wake: the reactor's one [`mio::Waker`], and the sinks an actor's answers cross to
//! the driver's thread through.

use crossbeam::channel::Sender;
use mio::{Registry, Token, Waker};
use specter_actuator::EffectCompleteSender;
use specter_core::{EffectCompletion, ProbeResponse, SendError};
use specter_sensor::ProberResponseSender;
use std::io;
use std::sync::Arc;

/// Cloneable handle to the Reactor's single mio Waker. [`Clone`] is structurally cheap —
/// [`Arc::clone`] of the underlying [`mio::Waker`], one atomic refcount bump per call.
///
/// The `pub(crate)` constructor [`WakeHandle::new`] is the only call site of [`mio::Waker::new`] in
/// the bin — `grep "Waker::new"` returns one production hit (here). A future contributor adding a
/// second wake-bearing sink either threads a clone of an existing [`WakeHandle`] through, or imports
/// [`mio::Waker`] afresh — the latter is a code-review red flag `grep "use mio::Waker"` makes visible
/// at one grep.
#[derive(Clone, Debug)]
pub(crate) struct WakeHandle(Arc<Waker>);

impl WakeHandle {
    /// Construct the single [`mio::Waker`] for this Poll registry.
    ///
    /// The `token` argument is supplied by the caller so this module stays token-agnostic —
    /// [`crate::driver::Reactor`] passes its `TOKEN_WAKER` constant in. Any other Poll registry is
    /// a bug: the project's structural invariant is one Poll per process; constructing a `WakeHandle`
    /// against a foreign registry would silently miss every wake edge.
    ///
    /// # Errors
    ///
    /// Propagates [`io::Error`] from `Waker::new` — kernel-pressure (`EMFILE` on the Waker fd) or
    /// programmer-error. Callers treat either as startup-fatal.
    pub(crate) fn new(registry: &Registry, token: Token) -> io::Result<Self> {
        Ok(Self(Arc::new(Waker::new(registry, token)?)))
    }

    /// Pulse the wake edge.
    ///
    /// Errors only when the paired Poll has been destroyed — the shutdown path; every production
    /// caller threads the result through `let _ = ...` because the next surviving wake (none, once
    /// Poll is gone) is the right reader. The bin's production wakes are a [`WakingSink`]'s: after
    /// each send, and as it drops.
    pub(crate) fn wake(&self) -> io::Result<()> {
        self.0.wake()
    }
}

/// The sink an actor's answers cross to the driver's thread through: each put on the channel, then
/// the driver woken to read it.
///
/// Dropped, it closes the channel, then wakes the driver once more, so the driver's next read finds
/// `Disconnected` (for the actuator's sink, [`super::reactor::DrainedTick::actuator_gone`]). A wake
/// before the close could find the channel empty, and the driver would sleep on past the end.
pub(crate) struct WakingSink<T> {
    tx: Sender<T>,
    /// Declared after `tx`: fields drop in declaration order, so the channel has closed by the time
    /// this wakes the driver.
    waker: WakeGuard,
}

impl<T> WakingSink<T> {
    pub(crate) const fn new(tx: Sender<T>, waker: WakeHandle) -> Self {
        Self { tx, waker: WakeGuard(waker) }
    }

    /// Put `message` on the channel, then wake the driver: woken first, the driver could find the
    /// channel empty and sleep on past it.
    pub(crate) fn send(&self, message: T) -> Result<(), SendError> {
        self.tx.send(message).map_err(|_| SendError)?;
        let _ = self.waker.0.wake();
        Ok(())
    }
}

/// Pulses its wake once more when dropped.
struct WakeGuard(WakeHandle);

impl Drop for WakeGuard {
    fn drop(&mut self) {
        let _ = self.0.wake();
    }
}

impl ProberResponseSender for WakingSink<ProbeResponse> {
    fn send(&self, response: ProbeResponse) -> Result<(), SendError> {
        Self::send(self, response)
    }
}

impl EffectCompleteSender for WakingSink<EffectCompletion> {
    fn send(&self, completion: EffectCompletion) -> Result<(), SendError> {
        Self::send(self, completion)
    }
}

#[cfg(test)]
mod tests {
    use super::{WakeHandle, WakingSink};
    use crossbeam::channel::{TryRecvError, unbounded};
    use mio::{Events, Poll, Token};
    use specter_actuator::EffectCompleteSender;
    use specter_core::{
        CorrelationId, EffectCompletion, EffectKey, EffectOutcome, ProbeCorrelation, ProbeOutcome,
        ProbeResponse, ProfileId, SubId,
    };
    use specter_sensor::ProberResponseSender;
    use std::time::{Duration, Instant};

    /// What either actor sends through its trait lands on its sink's channel, and the send pulses
    /// the wake: the reactor, woken, finds it queued.
    #[test]
    fn send_lands_on_channel_then_pulses_wake() {
        let mut poll = Poll::new().expect("Poll");
        let waker_token = Token(0xABC);
        let wake = WakeHandle::new(poll.registry(), waker_token).expect("WakeHandle");
        let (response_tx, responses) = unbounded();
        let (completion_tx, completions) = unbounded();
        // Alive past the poll below: a sink's drop pulses the wake too, which would answer it.
        let prober_sink = WakingSink::new(response_tx, wake.clone());
        let effect_sink = WakingSink::new(completion_tx, wake);

        // Through each trait: on the concrete type, `send` is the sink's own.
        let prober: &dyn ProberResponseSender = &prober_sink;
        prober
            .send(ProbeResponse {
                owner: ProfileId::default(),
                correlation: ProbeCorrelation::from(7),
                outcome: ProbeOutcome::Vanished,
            })
            .expect("send a response");
        let actuator: &dyn EffectCompleteSender = &effect_sink;
        actuator
            .send(EffectCompletion {
                key: EffectKey::Subtree { sub: SubId::default(), profile: ProfileId::default() },
                correlation: CorrelationId::default(),
                outcome: EffectOutcome::Ok,
            })
            .expect("send a completion");

        assert_eq!(
            responses.try_recv().map(|response| response.correlation),
            Ok(ProbeCorrelation::from(7))
        );
        assert_eq!(
            completions.try_recv().map(|completion| completion.outcome),
            Ok(EffectOutcome::Ok)
        );
        let mut events = Events::with_capacity(4);
        poll.poll(&mut events, Some(Duration::from_secs(2))).expect("poll unblocks via wake");
        assert!(
            events.iter().any(|event| event.token() == waker_token),
            "a send pulses TOKEN_WAKER",
        );
    }

    // The drop tests below construct a [`WakeHandle`] directly (no Reactor) and clone it test-side
    // so the underlying [`mio::Waker`] outlives the sink's drop. The clone is the test's analogue
    // of the production anchor in [`super::super::Reactor`]: there the Reactor's `waker` field holds
    // one Arc reference for the Poll's lifetime; here the test's `wake` binding holds one Arc
    // reference for the test function's lifetime. Both encode the same invariant —
    // [`Arc<mio::Waker>`] refcount ≥ 1 across the [`WakingSink`]'s drop edge — which mio's contract
    // requires for the post-drop wake to be observable.
    //
    // Without the clone the sink's drop runs while holding the sole reference; on Linux that closes
    // the Waker's eventfd as the drop ends and the pending wake-write is lost (Linux auto-deregisters
    // closed fds from epoll's interest and ready lists). On macOS the `EVFILT_USER` trigger queues
    // on the kqueue's own state and survives the filter teardown, so the same setup passes on macOS
    // even without the clone — passing for the wrong reason.

    /// Constructing a [`WakingSink`] and dropping it closes the paired
    /// [`crossbeam::channel::Receiver`] *and* pulses the `mio::Waker` exactly once — the production
    /// actuator-gone signal.
    ///
    /// Any queued message must drain cleanly (`Ok(_)`) BEFORE the receiver observes `Disconnected`,
    /// and the post-drop `Poll::poll` must return immediately with `TOKEN_WAKER` ready (proving the
    /// Drop-fired wake edge landed). Which of the two comes first is the order the sink's fields
    /// drop in: on one thread both have happened before the test can look.
    #[test]
    fn drop_closes_channel_then_pulses_wake() {
        let mut poll = Poll::new().expect("Poll");
        let waker_token = Token(0xABC);
        let wake = WakeHandle::new(poll.registry(), waker_token).expect("WakeHandle");
        let (tx, rx) = unbounded();

        let sink = WakingSink::new(tx, wake.clone());
        // Send one message so the channel has a queued message; the Drop-fired Disconnected must
        // surface AFTER the drain.
        sink.send("queued").expect("send");
        // Drain the prior send-then-wake pulse so the assertion below observes the Drop-fired edge
        // in isolation.
        let mut events = Events::with_capacity(4);
        poll.poll(&mut events, Some(Duration::from_millis(10)))
            .expect("drain prior send-then-wake pulse");

        drop(sink);

        // Drop-fired wake edge: the next poll returns immediately with TOKEN_WAKER ready.
        let start = Instant::now();
        poll.poll(&mut events, Some(Duration::from_secs(2)))
            .expect("Drop-fired wake unblocks poll");
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "Drop-fired wake unblocks immediately, took {:?}",
            start.elapsed(),
        );
        let observed: Vec<Token> = events.iter().map(mio::event::Event::token).collect();
        assert!(
            observed.contains(&waker_token),
            "Drop must pulse TOKEN_WAKER; observed {observed:?}",
        );

        // The queued send arrives normally (Ok), then the receiver observes Disconnected on the next
        // try_recv — proving the sender drop ran BEFORE the wake (and therefore happens-before any
        // consumer reaction to the wake edge).
        assert_eq!(
            rx.try_recv(),
            Ok("queued"),
            "queued send drains cleanly before Disconnected lands"
        );
        assert_eq!(
            rx.try_recv(),
            Err(TryRecvError::Disconnected),
            "post-drain try_recv observes Disconnected, NOT Empty",
        );

        // Explicitly drop wake at the end of the test to extend its lifetime
        drop(wake);
    }

    /// Drop on an empty channel still pulses the wake edge AND surfaces Disconnected immediately on
    /// the next `try_recv` — the pristine actuator-startup-fails scenario.
    #[test]
    fn drop_on_empty_channel_surfaces_disconnected_immediately() {
        let mut poll = Poll::new().expect("Poll");
        let waker_token = Token(0xDEF);
        let wake = WakeHandle::new(poll.registry(), waker_token).expect("WakeHandle");
        let (tx, rx) = unbounded::<&str>();

        let sink = WakingSink::new(tx, wake.clone());
        drop(sink);

        // Disconnected lands immediately — no queued sends to drain.
        assert_eq!(
            rx.try_recv(),
            Err(TryRecvError::Disconnected),
            "empty-channel drop surfaces Disconnected on the next try_recv",
        );
        // Wake edge fired on Drop, so the next poll returns immediately with TOKEN_WAKER ready.
        let mut events = Events::with_capacity(4);
        poll.poll(&mut events, Some(Duration::from_secs(2)))
            .expect("Drop-fired wake unblocks poll");
        assert!(
            events.iter().map(mio::event::Event::token).any(|t| t == waker_token),
            "Drop pulses TOKEN_WAKER",
        );

        // Explicitly drop wake at the end of the test to extend its lifetime
        drop(wake);
    }
}
