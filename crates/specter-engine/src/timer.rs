//! Timer heap. Tie-break on `(deadline, ProfileId, TimerId)`; cancelled timers are not removed
//! eagerly, only invalidated on pop.

use crate::counter::MonotonicCounter;
use specter_core::{ProfileId, TimerId, TimerKind};
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::time::Instant;

/// One pending timer.
///
/// Ordering is `(deadline, profile, id)` — the documented tie-break. `id` is unique within the heap's
/// lifetime, so the third tier guarantees a total order. `kind` rides on the entry as a dispatch
/// hint (pop validates it against the owning Profile's burst slot; the engine routes Settle vs
/// BurstDeadline directly without re-deriving from state) but is **not** part of the ordering
/// identity — a manual `Ord` impl makes that explicit and prevents a future field reorder from
/// silently changing tie-break semantics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimerEntry {
    pub deadline: Instant,
    pub profile: ProfileId,
    pub id: TimerId,
    pub kind: TimerKind,
}

impl Ord for TimerEntry {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.deadline
            .cmp(&other.deadline)
            .then_with(|| self.profile.cmp(&other.profile))
            .then_with(|| self.id.cmp(&other.id))
    }
}

impl PartialOrd for TimerEntry {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Min-heap of pending timers.
///
/// Lazy invalidation: a cancelled timer stays in the heap until [`pop_top`](Self::pop_top) returns
/// it; the engine drops it once it is the heap's earliest, due or not, checked against the owning
/// Profile's burst. `O(log n)` removal would force a slot map alongside the heap; the lazy form is
/// cheaper for the typical "schedule, fire, occasionally cancel" workload.
///
/// Sizing: live count is at most two per Active Profile — `Batching` holds `Settle` +
/// `BurstDeadline`; `Verifying` / `Draining` hold `BurstDeadline` alone; `Awaiting` and `Rebasing`
/// hold none. Stale entries are bounded by reads, not events: a note in `Batching` moves the burst's
/// window and inserts nothing, but for the one that makes a look due before the close, which re-arms
/// the rest once a read, and a popped `Settle` re-arms only where the window's close moved later.
/// What goes stale is a timer a phase change overtakes: that re-armed rest, the resting `Settle` a
/// closing read sent at once leaves (the deadline's, a cold Seed's), and `BurstDeadline` at
/// `Awaiting` entry.
///
/// **Visibility.** `pub(crate)` — the heap itself is engine-internal; the bin layer only ever holds
/// the [`TimerEntry`] returned by [`crate::Engine::pop_expired`]. Demoting the type keeps the engine
/// crate's public surface scoped to the dispatcher view of the timer subsystem.
#[derive(Debug, Default)]
pub(crate) struct TimerHeap {
    inner: BinaryHeap<Reverse<TimerEntry>>,
    /// Monotonic counter for `TimerId` minting. Saturation panics unconditionally (see
    /// [`MonotonicCounter::next`]).
    counter: MonotonicCounter<TimerId>,
}

impl TimerHeap {
    /// Schedule a fresh timer. Returns the minted [`TimerId`]; the engine stores this on the owning
    /// Profile's burst so `pop_expired` can recognize live timers from cancelled ones.
    ///
    /// `kind` rides along on the entry; on pop it tells the engine which burst slot to validate
    /// against and which transition to dispatch — without it, the engine would re-derive from state
    /// on every fire.
    ///
    /// The minted id is unique within this heap's lifetime. [`TimerId`] is a plain `u64` wrapper
    /// minted by [`MonotonicCounter`] (the id space lives in `specter_core`'s `ids` module); the
    /// heap stores it directly without a backing slotmap allocation, and lazy invalidation makes
    /// the per-id state cheap (one heap entry per schedule; no per-mint slot to free on cancel).
    #[must_use]
    pub fn schedule(&mut self, deadline: Instant, profile: ProfileId, kind: TimerKind) -> TimerId {
        let id = self.counter.next();
        self.inner.push(Reverse(TimerEntry { deadline, profile, id, kind }));
        id
    }

    /// When the timer `id` falls, while the heap holds it: a scan, for a reader no hot path holds.
    #[must_use]
    pub fn due(&self, id: TimerId) -> Option<Instant> {
        self.inner.iter().find(|entry| entry.0.id == id).map(|entry| entry.0.deadline)
    }

    #[must_use]
    pub fn peek_top(&self) -> Option<&TimerEntry> {
        self.inner.peek().map(|r| &r.0)
    }

    #[must_use]
    pub fn pop_top(&mut self) -> Option<TimerEntry> {
        self.inner.pop().map(|r| r.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use slotmap::KeyData;
    use specter_core::{ProfileId, TimerKind};
    use std::time::{Duration, Instant};

    fn pid(n: u64) -> ProfileId {
        ProfileId::from(KeyData::from_ffi(n))
    }

    #[test]
    fn empty_heap_peek_and_pop_return_none() {
        let mut h = TimerHeap::default();
        assert!(h.peek_top().is_none());
        assert!(h.pop_top().is_none());
    }

    #[test]
    fn schedule_returns_distinct_ids() {
        let mut h = TimerHeap::default();
        let now = Instant::now();
        let a = h.schedule(now, ProfileId::default(), TimerKind::Settle);
        let b = h.schedule(now, ProfileId::default(), TimerKind::Settle);
        let c = h.schedule(now, ProfileId::default(), TimerKind::Settle);
        assert_ne!(a, b);
        assert_ne!(b, c);
        assert_ne!(a, c);
    }

    /// Counter saturation — release-runnable. Pairs with the `MonotonicCounter` unit tests in
    /// `counter.rs`; this site test proves the heap wires the counter all the way through `schedule`
    /// rather than re-implementing the bump.
    #[test]
    #[should_panic(expected = "MonotonicCounter")]
    fn schedule_panics_on_counter_saturation() {
        let mut h = TimerHeap::default();
        h.counter.prime(u64::MAX);
        let _ = h.schedule(Instant::now(), ProfileId::default(), TimerKind::Settle);
    }

    #[test]
    fn monotonic_counter_persists_across_pops() {
        // Schedule → pop → schedule. The second-minted id must differ from the first; the counter
        // does not recycle on pop.
        let mut h = TimerHeap::default();
        let now = Instant::now();
        let a = h.schedule(now, ProfileId::default(), TimerKind::Settle);
        let _ = h.pop_top();
        let b = h.schedule(now, ProfileId::default(), TimerKind::Settle);
        assert_ne!(a, b);
    }

    #[test]
    fn peek_top_is_smallest_after_schedules() {
        let mut h = TimerHeap::default();
        let base = Instant::now();
        let later = base + Duration::from_millis(50);
        let earlier = base + Duration::from_millis(10);
        let _ = h.schedule(later, ProfileId::default(), TimerKind::Settle);
        let _ = h.schedule(earlier, ProfileId::default(), TimerKind::Settle);
        let top = h.peek_top().unwrap();
        assert_eq!(top.deadline, earlier);
    }

    #[test]
    fn pop_breaks_ties_by_profile_then_id() {
        // Same deadline, different profile: the smaller profile pops first even when scheduled later
        // — confirms profile-tier tie-break.
        let mut h = TimerHeap::default();
        let when = Instant::now();
        let p_high = pid(0xdead_beef);
        let p_low = pid(0x0001);
        let id_first = h.schedule(when, p_high, TimerKind::Settle);
        let id_second = h.schedule(when, p_low, TimerKind::Settle);
        let first = h.pop_top().unwrap();
        let second = h.pop_top().unwrap();
        assert_eq!(first.profile, p_low);
        assert_eq!(first.id, id_second);
        assert_eq!(second.profile, p_high);
        assert_eq!(second.id, id_first);
    }

    #[test]
    fn pop_breaks_ties_by_id_within_same_profile() {
        // Same deadline, same profile, two timers: the smaller-Ord TimerId pops first. TimerId is a
        // plain u64 wrapper so Ord is u64::cmp, but the test compares the actual minted ids rather
        // than assuming a mint order — keeps the assertion robust if MonotonicCounter's semantics
        // ever change.
        let mut h = TimerHeap::default();
        let when = Instant::now();
        let p = pid(1);
        let id_a = h.schedule(when, p, TimerKind::Settle);
        let id_b = h.schedule(when, p, TimerKind::Settle);
        let first = h.pop_top().unwrap().id;
        let second = h.pop_top().unwrap().id;
        let (smaller, larger) = if id_a < id_b { (id_a, id_b) } else { (id_b, id_a) };
        assert_eq!(first, smaller);
        assert_eq!(second, larger);
    }

    proptest! {
        #[test]
        fn prop_pop_drains_in_non_decreasing_order(
            deltas in prop::collection::vec(0u64..1_000_000, 1..32),
        ) {
            let mut h = TimerHeap::default();
            let base = Instant::now();
            for d in &deltas {
                let _ = h.schedule(base + Duration::from_micros(*d), ProfileId::default(), TimerKind::Settle);
            }
            let mut prev: Option<TimerEntry> = None;
            while let Some(top) = h.pop_top() {
                if let Some(p) = prev {
                    prop_assert!(p <= top, "out of order: {p:?} then {top:?}");
                }
                prev = Some(top);
            }
            prop_assert!(h.peek_top().is_none());
        }

        #[test]
        fn prop_schedule_returns_distinct_ids(n in 1usize..64) {
            let mut h = TimerHeap::default();
            let now = Instant::now();
            let mut ids = Vec::with_capacity(n);
            for _ in 0..n {
                ids.push(h.schedule(now, ProfileId::default(), TimerKind::Settle));
            }
            ids.sort();
            ids.dedup();
            prop_assert_eq!(ids.len(), n);
        }

        #[test]
        fn prop_peek_matches_pop(
            deltas in prop::collection::vec(0u64..1_000_000, 1..16),
        ) {
            let mut h = TimerHeap::default();
            let base = Instant::now();
            for d in &deltas {
                let _ = h.schedule(base + Duration::from_micros(*d), ProfileId::default(), TimerKind::Settle);
            }
            while let Some(&peeked) = h.peek_top() {
                prop_assert_eq!(Some(peeked), h.pop_top());
            }
        }
    }
}
