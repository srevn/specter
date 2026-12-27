//! The counter that mints correlation tokens, each past the last: a walk's
//! ([`specter_core::ProbeCorrelation`]) and an Effect's ([`specter_core::CorrelationId`]).

use std::any::type_name;
use std::marker::PhantomData;

/// The count of the `T`s minted, the last one's number: `0` before the first.
pub(crate) struct MonotonicCounter<T> {
    value: u64,
    // `fn() -> T`, since it hands `T`s out and holds none: `Send` and `Sync` whatever `T` is.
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
    /// Mint the next `T`, one past the last: the first is `1`.
    ///
    /// Panics at [`u64::MAX`], in every build: a number handed out twice would have a stale answer
    /// taken for the walk in flight's, or one run's completion counted toward another. Minting one
    /// a nanosecond takes some 580 years to get there, so what does is a bug.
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
