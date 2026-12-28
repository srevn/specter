//! What a watch does when its tree settles, and what that keeps: a watch that runs a command keeps
//! what its runs left and its `absorb` window, and a dynamic watch, which holds a watch a match of
//! its chain, keeps what it stamps on each and which lines it has made.

use crate::watch::state::burst::RunEnd;
use specter_core::{AbsorbMode, ClassSet, ScanConfig, SettleSpec, SubtreeScan};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

/// What a dynamic watch's own bursts, its walk's, are timed by.
///
/// Never what a match runs, which times its reaction: a `settle = "30s"` must not become thirty
/// seconds of mint latency. 150 ms coalesces an untar-style burst of entries into one pass, and 2 s
/// bounds mint latency under sustained chain churn.
pub(in crate::watch) const DISCOVERY_SETTLE: SettleSpec =
    SettleSpec { settle: Duration::from_millis(150), max_settle: Duration::from_secs(2) };

/// What a watch does when its tree settles, and what that keeps at rest: the one discriminant of a
/// watch's kind.
#[derive(Debug)]
pub(in crate::watch) enum Reaction {
    /// It runs a command where its view differs from its baseline.
    Spawn(SpawnState),
    /// A dynamic watch: it holds a watch a match of its chain, and runs nothing.
    Mint { spec: MintSpec, state: MintState },
}

/// What a watch that runs keeps at rest: what its runs left, its `absorb` window, and the bursts it
/// folded or that owed no run.
#[derive(Debug, Default)]
pub(in crate::watch) struct SpawnState {
    history: FireHistory,
    /// The operator's `absorb` window, `None` where none was armed or a fold spent it. One that
    /// lapsed stays until another replaces it: a burst it takes in may outlast it
    /// ([`crate::watch::HeldAnchor::folds`]).
    absorb: Option<AbsorbWindow>,
    /// The bursts an `absorb` folded, the mirror of [`FireHistory::fire_count`].
    absorb_count: u64,
    /// The bursts something asked for quiet that concluded on the baseline, owing no run:
    /// `absorb_count`'s twin, the decision being the watch's as a fold is.
    suppressed_count: u64,
}

impl SpawnState {
    /// What its runs left.
    #[must_use]
    pub(in crate::watch) const fn history(&self) -> &FireHistory {
        &self.history
    }

    /// Its `absorb` window, where it is live at `at`, now or an instant past (`at < expiry`): the
    /// one home of the liveness test.
    #[must_use]
    pub(in crate::watch) fn absorb_window_if_live(&self, at: Instant) -> Option<AbsorbWindow> {
        self.absorb.filter(|window| at < window.expiry)
    }

    /// The bursts an `absorb` folded.
    #[must_use]
    pub(in crate::watch) const fn absorb_count(&self) -> u64 {
        self.absorb_count
    }

    /// The bursts something asked for quiet that owed no run.
    #[must_use]
    pub(in crate::watch) const fn suppressed_count(&self) -> u64 {
        self.suppressed_count
    }

    /// A fire emitted `count` Effects at `at`: [`FireHistory::fire_count`] bumped by `count`,
    /// saturating, and [`FireHistory::last_fired_at`] stamped. `count` is a subtree run's `1`, or a
    /// per-file run's files.
    pub(in crate::watch) fn record_fired(&mut self, count: NonZeroU32, at: SystemTime) {
        self.history.fire_count = self.history.fire_count.saturating_add(u64::from(count.get()));
        self.history.last_fired_at = Some(at);
    }

    /// A run ended as `end` at `at`: [`FireHistory::last_run`].
    pub(in crate::watch) const fn record_ended(&mut self, end: RunEnd, at: SystemTime) {
        self.history.last_run = Some((at, end));
    }

    /// Arm the window, or re-arm it: last writer wins, over its mode and its expiry alike.
    pub(in crate::watch) const fn arm_absorb(&mut self, expiry: Instant, mode: AbsorbMode) {
        self.absorb = Some(AbsorbWindow { expiry, mode });
    }

    /// A burst folded: counted, saturating, and a [`AbsorbMode::ConsumeOnFirst`] window, by the mode
    /// it holds now, is spent.
    pub(in crate::watch) const fn note_absorb_fold(&mut self) {
        self.absorb_count = self.absorb_count.saturating_add(1);
        if matches!(self.absorb, Some(AbsorbWindow { mode: AbsorbMode::ConsumeOnFirst, .. })) {
            self.absorb = None;
        }
    }

    /// A burst asked for quiet concluded on the baseline: counted, saturating.
    pub(in crate::watch) const fn note_suppressed(&mut self) {
        self.suppressed_count = self.suppressed_count.saturating_add(1);
    }
}

/// What a watch's own runs leave for the operator to read; `Default` is "never run". Whether a burst
/// runs is its watch's to decide, by the baseline: nothing here decides.
///
/// Kept apart from [`specter_core::WatchParameters`]: parameters are what an edit replaces, and a
/// dynamic watch's are what each of its matches runs, while each watch keeps its own history through
/// both.
#[derive(Debug, Default)]
pub struct FireHistory {
    /// When the watch last emitted an Effect, by the wall clock; `None` until the first.
    pub last_fired_at: Option<SystemTime>,
    /// Cumulative Effect emissions across the watch's lifetime — `SubtreeRoot` increments by 1 per
    /// fire, `PerStableFile` by the per-file count of the emission pass. Saturating.
    pub fire_count: u64,
    /// How the watch's last run ended, and when its last command completed, by the wall clock; `None`
    /// until a first run has ended. While a run is in flight it is the one before's.
    pub last_run: Option<(SystemTime, RunEnd)>,
}

/// Operator `absorb` window — the per-watch record of intent that *outlives* individual bursts (a
/// long replication transfer can outlast many settle windows).
///
/// Nothing is due at its expiry: an un-consumed window needs no wake-up to go inert.
#[derive(Debug, Clone, Copy)]
pub(in crate::watch) struct AbsorbWindow {
    /// The instant it ends: a burst woken then or after is not taken in.
    pub(in crate::watch) expiry: Instant,
    /// Retirement discipline — see [`AbsorbMode`].
    pub(in crate::watch) mode: AbsorbMode,
}

/// What a dynamic watch stamps on each match: the scan its tree is read under, and the mask it hears
/// it by. Written at its founding alone, and copied by each match at its own. What a match runs is
/// no part of it: an edit moves that, and a match reads it through its dynamic watch
/// ([`crate::watch::Watches::parameters`]).
///
/// Built from a request's knobs ([`Self::new`]): its scan is a subtree's, so no match sits on a
/// chain.
#[derive(Debug)]
pub(in crate::watch) struct MintSpec {
    /// Behind its sharing handle: each match takes it as a refcount bump.
    scan_config: Arc<ScanConfig>,
    events: ClassSet,
}

impl MintSpec {
    /// What a dynamic watch stamps from its request's knobs: `scan` and `events`.
    #[must_use]
    pub(in crate::watch) fn new(scan: SubtreeScan, events: ClassSet) -> Self {
        Self { scan_config: Arc::new(ScanConfig::Subtree(scan)), events }
    }

    /// The scan each match's tree is read under.
    #[must_use]
    pub(in crate::watch) const fn scan_config(&self) -> &Arc<ScanConfig> {
        &self.scan_config
    }

    /// The mask each match hears its tree by.
    #[must_use]
    pub(in crate::watch) const fn events(&self) -> ClassSet {
        self.events
    }
}

/// A line a dynamic watch makes once in its lifetime ([`MintState::narrate_once`]).
#[derive(Clone, Copy, Debug)]
pub(in crate::watch) enum MintNarration {
    /// [`specter_core::Diagnostic::DiscoveryFanoutThreshold`]: its matches grew past the warning
    /// threshold.
    FanoutThreshold,
    /// [`specter_core::Diagnostic::DiscoveryUnsupportedAnchorKind`]: a match whose kind can anchor
    /// no watch.
    UnsupportedAnchorKind,
}

impl MintNarration {
    /// This narration's bit in [`MintState`]'s record.
    const fn bit(self) -> u8 {
        1 << self as u8
    }
}

/// What a dynamic watch keeps beside its [`MintSpec`]: which lines it has made, none at its founding.
/// It lives as long as the watch, and changes through its own edge alone.
#[derive(Debug, Default)]
pub(in crate::watch) struct MintState {
    /// The [`MintNarration`]s made, one bit each.
    narrated: u8,
}

impl MintState {
    /// Whether the dynamic watch makes `what` now: `true` the first time, `false` ever after — the
    /// check and the record are one edge, so a line is made once in its lifetime by construction.
    pub(in crate::watch) const fn narrate_once(&mut self, what: MintNarration) -> bool {
        let first = self.narrated & what.bit() == 0;
        self.narrated |= what.bit();
        first
    }
}

#[cfg(test)]
mod tests {
    use super::{AbsorbMode, MintNarration, MintState, SpawnState};
    use std::num::NonZeroU32;
    use std::time::{Duration, Instant, SystemTime};

    /// `record_fired` accumulates per-pass counts into `fire_count` and stamps `last_fired_at` with
    /// the supplied time.
    #[test]
    fn record_fired_bumps_count_and_stamps_last_fired() {
        let mut state = SpawnState::default();
        let t0 = SystemTime::UNIX_EPOCH;
        state.record_fired(NonZeroU32::MIN, t0);
        assert_eq!(state.history().fire_count, 1, "first fire bumps count by 1");
        assert_eq!(state.history().last_fired_at, Some(t0), "first fire stamps timestamp");

        // A PerStableFile-style aggregation: count=3 adds to the running total, timestamp advances.
        let t1 = t0 + Duration::from_millis(10);
        state.record_fired(NonZeroU32::new(3).expect("three"), t1);
        assert_eq!(state.history().fire_count, 4, "second fire aggregates: 1 + 3 = 4");
        assert_eq!(state.history().last_fired_at, Some(t1), "timestamp advances");
    }

    /// A fold is counted whatever window took it in, or none, and spends the window where the mode
    /// it holds then is [`AbsorbMode::ConsumeOnFirst`]: one that persists stands.
    #[test]
    fn a_fold_is_counted_and_spends_a_one_shot_window_alone() {
        let now = Instant::now();
        let expiry = now + Duration::from_millis(10);
        for (mode, stands) in [
            (Some(AbsorbMode::ConsumeOnFirst), false),
            (Some(AbsorbMode::PersistUntil), true),
            (None, false),
        ] {
            let mut state = SpawnState::default();
            if let Some(mode) = mode {
                state.arm_absorb(expiry, mode);
            }

            state.note_absorb_fold();

            assert_eq!(state.absorb_count(), 1, "{mode:?}");
            assert_eq!(state.absorb_window_if_live(now).is_some(), stands, "{mode:?}");
        }
    }

    /// Each line is made once in a dynamic watch's lifetime, and making one leaves the other unmade.
    #[test]
    fn narrate_once_makes_each_line_once() {
        let mut state = MintState::default();
        assert!(state.narrate_once(MintNarration::FanoutThreshold));
        assert!(!state.narrate_once(MintNarration::FanoutThreshold));
        assert!(state.narrate_once(MintNarration::UnsupportedAnchorKind));
        assert!(!state.narrate_once(MintNarration::UnsupportedAnchorKind));
    }
}
