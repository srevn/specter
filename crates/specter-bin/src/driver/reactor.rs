//! The thread's wait ([`Reactor`]): its one poll, what brings the thread back ([`Wake`]), and the
//! channel an actor wakes it through ([`WakingSink`]).

use crossbeam::channel::{Receiver, Sender, TryRecvError, unbounded};
use mio::unix::SourceFd;
use mio::{Events, Poll, Token, Waker};
use specter_actuator::EffectCompletionSender;
use specter_core::{EffectCompletion, ProbeResponse, SendError};
use specter_sensor::ProbeResponseSender;
use std::io::{self, ErrorKind};
use std::os::fd::{AsRawFd, BorrowedFd};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub(super) use mio::Interest;

/// Every source's token, and the waker's: no wait says which of them ended it.
const SOURCE: Token = Token(0);

/// The longest one wait lasts. A config says *never* by a time no kernel's call takes (`max_settle =
/// "999999h"`): past `i32::MAX` seconds macOS refuses it (xnu `bsd/kern/kern_time.c`
/// `timespec_is_valid`), and FreeBSD waits for good (`sys/kern/kern_event.c` `kqueue_scan`). The
/// tick after a wait cut to it finds nothing due.
const MAX_WAIT: Duration = Duration::from_hours(24);

/// What brings the thread back to one thing it holds, asked of that as a wait begins
/// ([`Reactor::wait`]).
pub(super) enum Wake<'s> {
    /// What stands there already, and no descriptor tells of.
    Now,
    /// What falls due then; or when to ask again of a source that the last tick could not move on,
    /// which by its descriptor would end every wait.
    Due(Instant),
    /// A descriptor, once there is what its holder waits for.
    Ready(BorrowedFd<'s>, Interest),
}

/// The thread's poll.
pub(crate) struct Reactor {
    poll: Poll,
    /// What each wait found ready, which nobody asks: the tick after it reads every source. It has
    /// room for all that can be ready at once, or an actor's wake left out would end the next wait
    /// for nothing.
    events: Events,
    /// Kept beside the sinks' clones: on Linux the last to go takes a wake not yet told with it.
    waker: Arc<Waker>,
}

impl Reactor {
    pub(crate) fn new() -> io::Result<Self> {
        let poll = Poll::new()?;
        let waker = Arc::new(Waker::new(poll.registry(), SOURCE)?);
        Ok(Self { poll, events: Events::with_capacity(32), waker })
    }

    /// A channel to the thread, for an actor's answers. Its sink wakes the poll by itself, so no
    /// wait is handed its source.
    ///
    /// It has no bound: a sink that met a full one would have to drop an answer, which its watch
    /// would then await for good.
    pub(crate) fn channel<T>(&self) -> (WakingSink<T>, WakingSource<T>) {
        let (tx, rx) = unbounded();
        let waker = WakeGuard(Arc::clone(&self.waker));
        (WakingSink { tx, waker }, WakingSource { rx, closed: false })
    }

    /// Wait until one of `wakes` brings the thread back, or an actor or a signal does. It may end
    /// for nothing, and does not say for what: the tick after it reads every source.
    ///
    /// A descriptor is in the poll for as long as the wait lasts. As it is registered each kernel
    /// looks at what stands there (Linux `fs/eventpoll.c` `ep_insert`, xnu `bsd/kern/kern_event.c`
    /// `kevent_register`, FreeBSD `sys/kern/kern_event.c` `kqueue_register`), so what a tick left
    /// in a source, or what has come since, ends the wait at once. mio's docs promise it nowhere.
    ///
    /// # Errors
    ///
    /// The poll's, or that of a descriptor it does not take, its kind kept and the call named: the
    /// reactor is of no use past one.
    pub(super) fn wait<'s>(&mut self, wakes: impl IntoIterator<Item = Wake<'s>>) -> io::Result<()> {
        let now = Instant::now();
        let mut bound = MAX_WAIT;
        let mut sources = Vec::new();
        for wake in wakes {
            match wake {
                Wake::Now => bound = Duration::ZERO,
                Wake::Due(at) => bound = bound.min(at.saturating_duration_since(now)),
                Wake::Ready(source, interest) => {
                    let source = source.as_raw_fd();
                    self.poll
                        .registry()
                        .register(&mut SourceFd(&source), SOURCE, interest)
                        .map_err(failed("registration"))?;
                    sources.push(source);
                }
            }
        }
        let ended = self.poll.poll(&mut self.events, Some(bound));
        // Whatever ended it: one left in would be refused at the next wait, by epoll alone.
        for source in &sources {
            self.poll
                .registry()
                .deregister(&mut SourceFd(source))
                .map_err(failed("deregistration"))?;
        }
        match ended {
            // By a signal, whose byte is in its pipe by now.
            Err(error) if error.kind() == ErrorKind::Interrupted => Ok(()),
            ended => ended.map_err(failed("poll")),
        }
    }
}

/// Says of an error, its kind kept, which `call` it came of.
fn failed(call: &'static str) -> impl Fn(io::Error) -> io::Error {
    move |error| io::Error::new(error.kind(), format!("{call} failed: {error}"))
}

/// An actor's end of a channel to the thread ([`Reactor::channel`]): each message it sends wakes
/// the thread, and so does its drop.
pub(crate) struct WakingSink<T> {
    tx: Sender<T>,
    /// Declared after `tx`: fields drop in their order, so the channel has closed by the time the
    /// thread is woken to find it so.
    waker: WakeGuard,
}

impl<T> WakingSink<T> {
    /// Put `message` on the channel, then wake the thread: woken first, it could find the channel
    /// empty and wait on past it.
    pub(crate) fn send(&self, message: T) -> Result<(), SendError> {
        self.tx.send(message).map_err(|_| SendError)?;
        let _ = self.waker.0.wake();
        Ok(())
    }
}

/// Wakes the thread once more as it drops.
struct WakeGuard(Arc<Waker>);

impl Drop for WakeGuard {
    fn drop(&mut self) {
        let _ = self.0.wake();
    }
}

impl ProbeResponseSender for WakingSink<ProbeResponse> {
    fn send(&self, response: ProbeResponse) -> Result<(), SendError> {
        Self::send(self, response)
    }
}

impl EffectCompletionSender for WakingSink<EffectCompletion> {
    fn send(&self, completion: EffectCompletion) -> Result<(), SendError> {
        Self::send(self, completion)
    }
}

/// The thread's end of an actor's channel ([`Reactor::channel`]).
pub(crate) struct WakingSource<T> {
    rx: Receiver<T>,
    closed: bool,
}

impl<T> WakingSource<T> {
    /// What was sent since the last read, in the order sent.
    pub(super) fn read(&mut self) -> Vec<T> {
        let mut messages = Vec::new();
        self.closed = loop {
            match self.rx.try_recv() {
                Ok(message) => messages.push(message),
                Err(end) => break end == TryRecvError::Disconnected,
            }
        };
        messages
    }

    /// Whether the sink had gone by the last read, behind the last message that read handed over.
    /// The read itself finds it: a message can come between it and a look of its own.
    pub(super) const fn is_closed(&self) -> bool {
        self.closed
    }
}

#[cfg(test)]
mod tests {
    use super::{Interest, Reactor, Wake};
    use specter_actuator::EffectCompletionSender;
    use specter_core::{
        CorrelationId, EffectCompletion, EffectOutcome, ProbeCorrelation, ProbeOutcome,
        ProbeResponse, WatchId,
    };
    use specter_sensor::ProbeResponseSender;
    use std::io::{Read, Write};
    use std::iter;
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};

    /// Whether anything but its bound, a tenth of a second, ends a wait for `wakes`.
    fn is_ended<'s>(reactor: &mut Reactor, wakes: impl IntoIterator<Item = Wake<'s>>) -> bool {
        let bound = Wake::Due(Instant::now() + Duration::from_millis(100));
        reactor.wait(iter::once(bound).chain(wakes)).expect("the wait");
        !reactor.events.is_empty()
    }

    /// What a tick left in a source ends the next wait, and each after it, though nothing more comes;
    /// once the last of it is read none is ended.
    #[test]
    fn what_a_tick_left_in_a_source_ends_the_next_wait() {
        let mut reactor = Reactor::new().expect("a poll");
        let (mut source, mut far) = UnixStream::pair().expect("a pair of sockets");
        let mut ends_a_wait = |source: &UnixStream| {
            is_ended(&mut reactor, [Wake::Ready(source.as_fd(), Interest::READABLE)])
        };
        assert!(!ends_a_wait(&source), "nothing has come");
        far.write_all(b"ab").expect("the source has room");
        for left in ["both bytes", "one of them"] {
            assert!(ends_a_wait(&source), "{left}");
            assert!(ends_a_wait(&source), "{left}, which no tick has read");
            source.read_exact(&mut [0]).expect("a byte");
        }
        assert!(!ends_a_wait(&source), "the last is read");
    }

    /// What either actor sends through its trait ends a wait, and so does its sink's end: one each,
    /// read or not.
    #[test]
    fn what_an_actor_sends_ends_a_wait_and_so_does_its_end() {
        let mut reactor = Reactor::new().expect("a poll");
        let (answer_sink, _answers) = reactor.channel();
        let (completion_sink, _completions) = reactor.channel();
        let mut is_woken = || is_ended(&mut reactor, []);
        assert!(!is_woken(), "nothing was sent");

        // Through each trait: on the concrete type, `send` is the sink's own.
        let prober: &dyn ProbeResponseSender = &answer_sink;
        let response = ProbeResponse {
            owner: WatchId::default(),
            correlation: ProbeCorrelation::default(),
            outcome: ProbeOutcome::Vanished,
        };
        prober.send(response).expect("send an answer");
        assert_eq!([is_woken(), is_woken()], [true, false], "an answer");

        let actuator: &dyn EffectCompletionSender = &completion_sink;
        let completion = EffectCompletion {
            watch: WatchId::default(),
            correlation: CorrelationId::default(),
            outcome: EffectOutcome::Ok,
        };
        actuator.send(completion).expect("send a completion");
        assert_eq!([is_woken(), is_woken()], [true, false], "a completion");
        drop(completion_sink);
        assert_eq!([is_woken(), is_woken()], [true, false], "the actuator's end");
    }

    /// A deadline as far as a config's `max_settle = "999999h"` puts it, past what the kernel's call
    /// takes for a time, is waited for all the same, and no longer than a nearer one beside it.
    #[test]
    fn a_deadline_however_far_is_waited_for() {
        let mut reactor = Reactor::new().expect("a poll");
        let (sink, _source) = reactor.channel();
        sink.send(()).expect("the source stands");
        let far = Instant::now() + Duration::from_hours(999_999);
        reactor.wait([Wake::Due(far)]).expect("the wait");
        assert!(!reactor.events.is_empty(), "the message ends it");
        assert!(!is_ended(&mut reactor, [Wake::Due(far)]), "the nearer does");
    }

    /// What a sink sent is read once, in its order, and its end behind the last of it, by the same
    /// read.
    #[test]
    fn a_sink_that_goes_is_told_behind_the_last_it_sent() {
        let reactor = Reactor::new().expect("a poll");
        let (sink, mut source) = reactor.channel();
        sink.send(1).expect("send");
        sink.send(2).expect("send");
        assert_eq!((source.read(), source.is_closed()), (vec![1, 2], false));
        assert_eq!((source.read(), source.is_closed()), (vec![], false));

        sink.send(3).expect("send");
        drop(sink);
        assert_eq!((source.read(), source.is_closed()), (vec![3], true));
    }
}
