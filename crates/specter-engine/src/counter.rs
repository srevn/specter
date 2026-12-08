//! Monotonic-id counter. Engine-internal abstraction shared by every correlation-token mint site —
//! probe correlations ([`specter_core::ProbeCorrelation`]), effect correlations
//! ([`specter_core::CorrelationId`]), and timer ids ([`specter_core::TimerId`]). The three id types
//! are declared by the `monotonic_id!` macro in `specter_core::ids`; their shared `From<u64>` impl
//! is what this counter mints through.
//!
//! Counter saturation is treated as fatal. A 64-bit counter advanced one tick per nanosecond
//! saturates after ~580 years, so the assertion exists to catch programming errors (a counter wired
//! into an unbounded retry loop, a fuzzer running for weeks) rather than realistic workload
//! exhaustion. Pausing the engine on saturation would be fictional recovery — at the saturation
//! boundary the counter's identity space is already corrupted, so the only honest outcome is to panic
//! and surface the bug.

use std::any::type_name;
use std::marker::PhantomData;

/// Engine-resident monotonic id counter.
///
/// `T` is the typed wrapper the counter produces — [`specter_core::ProbeCorrelation`],
/// [`specter_core::CorrelationId`], or [`specter_core::TimerId`]. The phantom marker pins the
/// produced type at compile time: passing a `MonotonicCounter<ProbeCorrelation>` where a
/// `MonotonicCounter<CorrelationId>` is expected is a type error, closing the cross-space-confusion
/// hazard the typed wrappers were introduced to forbid.
///
/// `PhantomData<fn() -> T>` is the variance-correct marker for "produces `T`, never owns `T`" —
/// covariant in `T` and `Send + Sync` regardless of `T`'s thread-safety. The choice keeps
/// [`Engine`](crate::Engine) auto-derivable as `Send + Sync` without bubbling a `T: Send + Sync`
/// bound up to the counter's owner.
pub(crate) struct MonotonicCounter<T> {
    value: u64,
    _marker: PhantomData<fn() -> T>,
}

impl<T> Default for MonotonicCounter<T> {
    fn default() -> Self {
        Self { value: 0, _marker: PhantomData }
    }
}

impl<T> std::fmt::Debug for MonotonicCounter<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MonotonicCounter<{}>({})", type_name::<T>(), self.value)
    }
}

impl<T: From<u64>> MonotonicCounter<T> {
    /// Mint the next id. Bumps the counter monotonically and wraps the new value via `T::from(u64)`.
    ///
    /// **Panics** when the counter is already at [`u64::MAX`]. The assertion is unconditional (not
    /// `debug_assert!`) so the check survives release builds — silent saturation (via
    /// `saturating_add`) produces duplicate ids and corrupts every consumer that relies on
    /// per-counter uniqueness: stale-response detection (probe), lazy invalidation (timer), and a
    /// run's count of its completions (effect).
    #[must_use]
    pub(crate) fn next(&mut self) -> T {
        assert!(
            self.value < u64::MAX,
            "MonotonicCounter<{}> saturated at u64::MAX; engine cannot mint \
             further ids without corrupting the id space",
            type_name::<T>(),
        );
        self.value += 1;
        T::from(self.value)
    }

    /// The id [`Self::next`] mints next, without minting it.
    #[must_use]
    pub(crate) fn upcoming(&self) -> T {
        T::from(self.value.saturating_add(1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Local stand-in token, kept inside this module so the counter's unit tests don't drag in
    /// `specter-core`. Mirrors the shape of the real wrappers (tuple struct over `u64` with a
    /// `From<u64>` impl).
    #[derive(Debug, Eq, PartialEq)]
    struct StubId(u64);

    impl From<u64> for StubId {
        fn from(v: u64) -> Self {
            Self(v)
        }
    }

    #[test]
    fn default_counter_starts_at_zero() {
        let counter: MonotonicCounter<StubId> = MonotonicCounter::default();
        assert_eq!(counter.value, 0);
    }

    #[test]
    fn first_mint_returns_one() {
        let mut counter: MonotonicCounter<StubId> = MonotonicCounter::default();
        assert_eq!(counter.next(), StubId(1));
        assert_eq!(counter.value, 1);
    }

    #[test]
    fn mints_advance_monotonically() {
        let mut counter: MonotonicCounter<StubId> = MonotonicCounter::default();
        let first = counter.next();
        let second = counter.next();
        let third = counter.next();
        assert_eq!(first, StubId(1));
        assert_eq!(second, StubId(2));
        assert_eq!(third, StubId(3));
    }

    #[test]
    fn last_mint_succeeds_at_u64_max() {
        // From u64::MAX - 1, exactly one more mint succeeds, returning u64::MAX; the one after
        // panics.
        let mut counter = MonotonicCounter::<StubId> { value: u64::MAX - 1, _marker: PhantomData };
        assert_eq!(counter.next(), StubId(u64::MAX));
        assert_eq!(counter.value, u64::MAX);
    }

    /// Release-runnable: no `cfg_attr(not(debug_assertions), ignore)` gate, since the `assert!` in
    /// `next()` fires unconditionally.
    #[test]
    #[should_panic(expected = "MonotonicCounter")]
    fn panics_when_already_at_u64_max() {
        let mut counter = MonotonicCounter::<StubId> { value: u64::MAX, _marker: PhantomData };
        let _ = counter.next();
    }

    #[test]
    fn debug_carries_type_name_and_value() {
        let mut counter: MonotonicCounter<StubId> = MonotonicCounter::default();
        let _ = counter.next();
        let debug = format!("{counter:?}");
        assert!(debug.contains("StubId"), "debug should mention type T: {debug}");
        assert!(debug.ends_with("(1)"), "debug should mention value: {debug}");
    }
}
